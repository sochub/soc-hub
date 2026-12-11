"""Alert pre-triage: the pure scoring, then one scenario through the sweep, the actions and the API."""
import asyncio
import secrets
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import HTTPException
from sqlalchemy import delete, select

from app.ai.errors import AISlotBusy
from app.api import deps
from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models.artifact import Artifact
from app.models.audit_log import AuditLog
from app.models.case import Alert, Case, TimelineEvent
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.case_triage import CaseTriageResult
from app.models.ioc import IOC
from app.models.membership import TenantMembership
from app.models.tenant import Tenant
from app.models.user import User
from app.services import pretriage as pt

NOISE = {"seen": 40, "dismissed": 6, "dismiss_days": 3, "promoted": 0}
ACT = {"mode": "act", "promote_at": 85, "dismiss_at": 85}


def test_fingerprint_ignores_what_changes_between_firings():
    a = pt.fingerprint("EDR", "Failed login 37 times from 10.1.2.3 on WS-12", {"host": "ws-12"})
    b = pt.fingerprint("edr", "Failed login 2 times from 192.168.0.9 on db-server", {"agent": {"name": "DB-Server"}})
    assert a == b == "edr|failed login # times from # on @"
    assert pt.fingerprint("edr", "Other") != a
    assert pt.fingerprint(None, None, [1, "x"]) == "|"  # any payload shape, no title


def test_entities_from_known_keys_only():
    e = pt.entities({"agent": {"name": "WS-1", "id": "007"}, "data": {"srcuser": "Bob", "note": "x"}, "items": [{"hostname": "h2"}]})
    assert e == {"host": {"ws-1", "h2"}, "user": {"bob"}}
    assert pt.entities(None) == pt.entities("text") == {"host": set(), "user": set()}


def test_decide_without_a_model():
    intel = pt.decide("low", {"seen": 3, "intel": ["c2.example.com"]})
    assert (intel["verdict"], intel["confidence"], intel["needs_model"]) == ("malicious", 90, False)
    noise = pt.decide("low", NOISE)
    assert (noise["verdict"], noise["confidence"], noise["needs_model"]) == ("benign", 87, False)
    assert noise["priority"] < pt.decide("low", {"seen": 40})["priority"]
    # one bulk dismiss (one day) is not a habit; a new host is not the same decision
    assert pt.decide("low", {**NOISE, "dismiss_days": 1})["needs_model"]
    assert pt.decide("low", {**NOISE, "new_entity": True})["needs_model"]
    assert pt.decide("low", {**NOISE, "promoted": 1})["needs_model"]
    assert pt.decide("medium", {"seen": 0})["verdict"] is None  # no model, nothing decisive: not rated


def test_model_alone_is_capped():
    alone = pt.decide("medium", {"seen": 9}, {"verdict": "malicious", "reason": "encoded powershell"})
    assert (alone["verdict"], alone["confidence"]) == ("malicious", pt.MODEL_ALONE)
    new = pt.decide("medium", {"seen": 0}, {"verdict": "malicious", "reason": "r"})
    assert new["confidence"] == pt.MODEL_ALONE_CAP
    assert pt.decide("medium", {"seen": 9, "promoted": 1}, {"verdict": "suspicious"})["confidence"] == 85
    assert pt.decide("medium", {"seen": 9, "dismissed": 2, "dismiss_days": 1}, {"verdict": "benign"})["confidence"] == 75
    assert pt.decide("medium", {"seen": 9}, {"verdict": "nonsense"})["verdict"] is None


def test_action_guardrails():
    noise = pt.decide("low", NOISE)
    assert pt.action_for(noise, "low", NOISE, ACT) == "dismiss"
    assert pt.action_for(noise, "high", NOISE, ACT) is None
    assert pt.action_for(noise, "low", {**NOISE, "open_case_id": 4}, ACT) is None
    assert pt.action_for(noise, "low", {**NOISE, "intel": ["x"]}, ACT) is None
    assert pt.action_for(noise, "low", {**NOISE, "dismissed": 4}, ACT) is None
    assert pt.action_for(noise, "low", NOISE, {**ACT, "dismiss_at": None}) is None
    # a confident model can never dismiss by itself, whatever the threshold
    model_benign = pt.decide("low", {"seen": 9, "dismissed": 2, "dismiss_days": 2}, {"verdict": "benign"})
    assert pt.action_for({**model_benign, "confidence": 99}, "low", {"seen": 9, "dismissed": 2}, ACT) is None
    intel = pt.decide("low", {"intel": ["x"]})
    assert pt.action_for(intel, "low", {"intel": ["x"]}, ACT) == "promote"
    assert pt.action_for(intel, "low", {"intel": ["x"]}, {**ACT, "promote_at": None}) is None


def test_normalise_rejects_unsafe_settings():
    assert pt.normalise(None) == {"mode": "off", "promote_at": None, "dismiss_at": None, "enabled_at": None}
    assert pt.normalise({"mode": "act", "promote_at": 10, "dismiss_at": 50, "enabled_at": 3}) == \
        {"mode": "act", "promote_at": None, "dismiss_at": None, "enabled_at": None}


def test_every_scheduled_task_is_registered():
    """A beat entry whose module the worker never imports fails every minute with KeyError, and only in the logs."""
    from app.worker import celery_app
    missing = [e["task"] for e in celery_app.conf.beat_schedule.values() if e["task"] not in celery_app.tasks]
    assert not missing, missing


class _Model:
    def __init__(self, verdict="malicious", busy=False):
        self.calls, self.verdict, self.busy = [], verdict, busy

    async def pretriage_alert(self, data):
        self.calls.append(data)
        if self.busy:
            raise AISlotBusy("busy")
        return {"verdict": self.verdict, "reason": "stub"}


def _deny():
    raise HTTPException(status_code=403, detail="Insufficient permissions")


async def _scenario(monkeypatch):
    await engine.dispose()
    h = secrets.token_hex(3)
    now = datetime.now(timezone.utc)
    cfg = {**ACT, "enabled_at": (now - timedelta(hours=1)).isoformat()}
    queued = []
    from app.tasks import triage as triage_task
    from app.workflows import events
    monkeypatch.setattr(triage_task.run_case_triage_task, "delay", lambda *a: queued.append(("triage", a)))
    monkeypatch.setattr(events, "emit_event", lambda *a, **k: queued.append(("event", a, k)))
    state = {"role": "admin"}
    monkeypatch.setattr(deps, "_active_role", lambda u: state["role"])
    tenants, n = [], 0

    def alert(tid, title, payload, *, severity="low", status="pending", age=timedelta(minutes=5)):
        nonlocal n
        n += 1
        return Alert(tenant_id=tid, source="edr", external_id=f"{h}-{n}", title=title, payload=payload,
                     severity=severity, status=status, created_at=now - age)

    async with AsyncSessionLocal() as db:
        try:
            t, t2 = Tenant(name="pt", slug=f"pt-{h}-a", alert_pretriage=cfg), Tenant(name="pt", slug=f"pt-{h}-b")
            user = User(email=f"pt-{h}@example.test", hashed_password=get_password_hash(secrets.token_hex(8)),
                        is_active=True)
            db.add_all([t, t2, user])
            await db.flush()
            tid, uid = int(t.id), int(user.id)
            tenants += [tid, int(t2.id)]
            db.add(TenantMembership(user_id=uid, tenant_id=tid, role="admin"))

            # History: three kinds of alert, six dismissed alerts each, decided in three different ways.
            habit = [alert(tid, "Backup job finished on ws-1", {"host": "ws-1"}, status="dismissed", age=timedelta(days=d))
                     for d in (2, 2, 3, 3, 4, 4)]
            bulk = [alert(tid, "Port scan detected", {"host": "ws-1"}, status="dismissed", age=timedelta(days=2))
                    for _ in range(6)]
            auto = [alert(tid, "Agent heartbeat late", {"host": "ws-1"}, status="dismissed", age=timedelta(days=d))
                    for d in (2, 3, 4, 5, 6, 7)]
            db.add_all(habit + bulk + auto)
            await db.flush()
            for a in habit + bulk + auto:  # people dismissed habit and bulk; a workflow dismissed auto
                db.add(AuditLog(category="change", entity_type="alert", entity_id=a.id, action="alert_dismissed",
                                tenant_id=tid, user_id=None if a in auto else uid, created_at=a.created_at))

            open_case = Case(title="pt open case", tenant_id=tid)
            db.add(open_case)
            await db.flush()
            db.add_all([CaseAsset(case_id=open_case.id, tenant_id=tid, name="SRV-9", asset_type="host"),
                        IOC(tenant_id=tid, ioc_type="domain", value="c2.example.com", status="active")])

            new = {
                "habit": alert(tid, "Backup job finished on ws-1", {"host": "ws-1"}),
                "habit_high": alert(tid, "Backup job finished on ws-1", {"host": "ws-1"}, severity="high"),
                "habit_new_host": alert(tid, "Backup job finished on ws-77", {"host": "ws-77"}),
                "bulk": alert(tid, "Port scan detected", {"host": "ws-1"}),
                "auto": alert(tid, "Agent heartbeat late", {"host": "ws-1"}),
                "intel1": alert(tid, "DNS query to known C2", {"query": "c2.example.com", "host": "ws-3"}),
                "intel2": alert(tid, "DNS query to known C2", {"query": "c2.example.com", "host": "ws-4"}),
                "case": alert(tid, "Odd service installed", {"hostname": "srv-9"}),
                "old": alert(tid, "Before the feature was on", {}, age=timedelta(hours=3)),
                "list": alert(tid, "Payload is a list", [1, 2]),
                "other_tenant": alert(int(t2.id), "DNS query to known C2", {"query": "c2.example.com"}),
            }
            burst = [alert(tid, f"Encoded PowerShell on ws-{i}", {"host": f"ws-{i}"}, severity="medium") for i in range(20, 25)]
            db.add_all([*new.values(), *burst])
            await db.commit()
            ids = {k: int(a.id) for k, a in new.items()}
            burst_ids = [int(a.id) for a in burst]

            async def get(aid):
                return (await db.execute(select(Alert).where(Alert.id == aid)
                                         .execution_options(populate_existing=True))).scalars().one()

            # --- the sweep ---
            model = _Model("malicious")
            done = await pt.sweep_tenant(db, tid, cfg, ai=model, now=now)

            a = await get(ids["habit"])  # repeats what people did on three different days
            assert (a.status, a.pretriage["action"], a.pretriage["verdict"]) == ("dismissed", "dismissed", "benign"), a.pretriage
            assert a.dismiss_reason.startswith("Pre-triage: ") and "dismissed 6 alerts" in a.dismiss_reason
            a = await get(ids["habit_high"])  # never a high alert
            assert (a.status, a.pretriage["verdict"], a.pretriage["proposed"]) == ("pending", "benign", None)
            a = await get(ids["habit_new_host"])  # same kind, host never seen: the model is asked, nothing is dismissed
            assert a.status == "pending" and a.pretriage["signals"]["new_entity"] is True
            a = await get(ids["bulk"])  # six dismissals in one day are one decision
            assert a.status == "pending" and a.pretriage["signals"]["dismiss_days"] == 1
            a = await get(ids["auto"])  # a workflow's dismissals are not people's
            assert a.status == "pending" and a.pretriage["signals"]["dismissed"] == 0

            i1, i2 = await get(ids["intel1"]), await get(ids["intel2"])  # two hosts, one kind: one case
            assert i1.status == i2.status == "promoted" and i1.case_id == i2.case_id != open_case.id
            assert i1.pretriage["verdict"] == "malicious" and i1.pretriage["signals"]["intel"] == ["c2.example.com"]
            made = (await db.execute(select(Case).where(Case.id == i1.case_id))).scalars().one()
            assert made.tenant_id == tid and "pre-triage" in made.tags and "Known bad indicator" in made.description
            assets = set((await db.execute(select(CaseAsset.name).where(CaseAsset.case_id == made.id))).scalars())
            assert assets == {"ws-3", "ws-4"}
            assert [q[0] for q in queued] == ["triage", "event"], queued  # one new case, announced once

            a = await get(ids["case"])  # its host is an asset of an open case
            assert (a.status, a.case_id, a.pretriage["verdict"]) == ("promoted", open_case.id, "suspicious")
            note = (await db.execute(select(TimelineEvent.content).where(TimelineEvent.case_id == open_case.id))).scalars().all()
            assert any(f"Alert #{a.id}" in c for c in note)

            scored = [await get(i) for i in burst_ids]  # five equal alerts: one model call, capped confidence
            assert [x.pretriage["verdict"] for x in scored] == ["malicious"] * 5
            assert {x.pretriage["confidence"] for x in scored} == {pt.MODEL_ALONE_CAP} and all(x.status == "pending" for x in scored)
            assert len([c for c in model.calls if "PowerShell" in c["title"]]) == 1
            assert (await get(ids["list"])).priority is not None
            assert (await get(ids["old"])).priority is None
            other = await get(ids["other_tenant"])
            assert other.priority is None and other.fingerprint is None and other.status == "pending"
            assert done["dismissed"] == 1 and done["promoted"] == 3, done
            audit = (await db.execute(select(AuditLog).where(
                AuditLog.entity_type == "alert", AuditLog.entity_id == ids["habit"], AuditLog.actor == "pretriage"))).scalars().one()
            assert audit.user_id is None and audit.changes["by"] == "pretriage"

            # a second sweep changes nothing and asks nothing
            calls = len(model.calls)
            assert (await pt.sweep_tenant(db, tid, cfg, ai=model, now=now))["scored"] == 0 and len(model.calls) == calls

            # --- a busy model: the alert waits, then is scored without it and never acted on ---
            late = alert(tid, "Something nobody has seen", {"host": "ws-1"})
            db.add(late)
            await db.commit()
            late_id = int(late.id)
            busy = _Model(busy=True)
            assert (await pt.sweep_tenant(db, tid, cfg, ai=busy, now=now))["waiting"] == 1
            assert (await get(late_id)).priority is None
            await pt.sweep_tenant(db, tid, cfg, ai=busy, now=now + timedelta(minutes=11))
            a = await get(late_id)
            assert a.priority is not None and a.pretriage["verdict"] is None and a.pretriage["model_status"] == "unavailable"

            # --- score only: says what it would do, does nothing ---
            watch = alert(tid, "Backup job finished on ws-1", {"host": "ws-1"})
            db.add(watch)
            await db.commit()
            watch_id = int(watch.id)
            await pt.sweep_tenant(db, tid, {**cfg, "mode": "score"}, ai=model, now=now)
            a = await get(watch_id)
            assert (a.status, a.pretriage["proposed"], a.pretriage["action"]) == ("pending", "dismiss", None)

            # --- API ---
            app.dependency_overrides[deps.get_current_active_user] = lambda: user
            app.dependency_overrides[deps.get_effective_tenant_id] = lambda: tid
            app.dependency_overrides[deps.require_analyst_or_above] = (
                lambda: user if state["role"] in ("admin", "analyst") else _deny())
            app.dependency_overrides[deps.require_admin] = lambda: user if state["role"] == "admin" else _deny()
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
                r = await c.get("/api/v1/alerts/", params={"sort": "-priority", "status": "pending"})
                pri = [x["priority"] for x in r.json()]
                assert r.status_code == 200 and pri == sorted(pri, key=lambda p: (p is None, -(p or 0))), pri
                r = await c.get("/api/v1/alerts/", params={"pretriage_action": "dismissed"})
                assert [x["id"] for x in r.json()] == [ids["habit"]]
                assert len((await c.get("/api/v1/alerts/", params={"pretriage_action": "any"})).json()) == 4

                state["role"] = "viewer"
                assert (await c.post(f"/api/v1/alerts/{ids['habit']}/reopen")).status_code == 403
                assert (await c.get("/api/v1/alert-pretriage/settings")).status_code == 403
                state["role"] = "admin"
                assert (await c.post(f"/api/v1/alerts/{ids['bulk']}/reopen")).status_code == 409  # not dismissed
                assert (await c.post(f"/api/v1/alerts/{ids['other_tenant']}/reopen")).status_code == 404
                r = await c.post(f"/api/v1/alerts/{ids['habit']}/reopen")
                assert r.status_code == 200 and r.json()["status"] == "pending" and r.json()["pretriage"]["reopened"] is True

                r = await c.get("/api/v1/alert-pretriage/settings")
                assert r.json()["stats"] | {"scored": 0} == {
                    "scored": 0, "promoted": 3, "dismissed": 1, "would_promote": 0, "would_dismiss": 1, "reopened": 1,
                    "promoted_false_positive": 0}, r.json()
                for bad in ({"mode": "act", "dismiss_at": 50}, {"mode": "act", "promote_at": 20}, {"mode": "auto"}):
                    assert (await c.put("/api/v1/alert-pretriage/settings", json=bad)).status_code == 422
                r = await c.put("/api/v1/alert-pretriage/settings", json={"mode": "off"})
                assert r.status_code == 200 and r.json()["mode"] == "off" and r.json()["promote_at"] is None
                r = await c.put("/api/v1/alert-pretriage/settings", json={"mode": "score", "promote_at": 90})
                assert r.json()["enabled_at"] > cfg["enabled_at"]  # off and on again starts from now

            # a reopened alert is never acted on again, even with nothing else changed
            await db.execute(Alert.__table__.update().where(Alert.id == ids["habit"]).values(priority=None))
            await db.commit()
            await pt.sweep_tenant(db, tid, cfg, ai=model, now=now)
            a = await get(ids["habit"])
            assert a.status == "pending" and a.pretriage["proposed"] == "dismiss" and a.pretriage["action"] is None
        finally:
            app.dependency_overrides.clear()
            await db.rollback()
            case_ids = (await db.execute(select(Case.id).where(Case.tenant_id.in_(tenants)))).scalars().all()
            art_ids = (await db.execute(select(Artifact.id).where(Artifact.tenant_id.in_(tenants)))).scalars().all()
            await db.execute(delete(AuditLog).where(AuditLog.tenant_id.in_(tenants)))
            await db.execute(delete(Alert).where(Alert.tenant_id.in_(tenants)))
            await db.execute(delete(IOC).where(IOC.tenant_id.in_(tenants)))
            await db.execute(delete(CaseAsset).where(CaseAsset.tenant_id.in_(tenants)))
            await db.execute(delete(CaseTriageResult).where(CaseTriageResult.tenant_id.in_(tenants)))
            await db.execute(delete(TimelineEvent).where(TimelineEvent.case_id.in_(case_ids)))
            await db.execute(delete(CaseArtifact).where(CaseArtifact.case_id.in_(case_ids)))
            await db.execute(delete(Artifact).where(Artifact.id.in_(art_ids)))
            await db.execute(delete(Case).where(Case.id.in_(case_ids)))
            await db.execute(delete(TenantMembership).where(TenantMembership.tenant_id.in_(tenants)))
            await db.execute(delete(User).where(User.email == f"pt-{h}@example.test"))
            await db.execute(delete(Tenant).where(Tenant.id.in_(tenants)))
            await db.commit()
            await engine.dispose()


def test_pretriage_sweep_actions_and_api(monkeypatch):
    asyncio.run(_scenario(monkeypatch))
