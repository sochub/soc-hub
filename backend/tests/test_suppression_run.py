"""Running a suppression rule over the alerts that are already pending: same matching as at ingest, what it leaves
alone (cases, decided and reopened alerts, other tenants), the cap per run, audit, roles."""
import asyncio
import secrets
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import delete, select, update

from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models.audit_log import AuditLog
from app.models.case import Alert, Case
from app.models.membership import TenantMembership
from app.models.suppression_rule import SuppressionRule
from app.models.tenant import Tenant
from app.models.user import User
from app.services import suppression_service
from tests.session_fixtures import make_web_token

API = "/api/v1/suppressions"


def c(field, op, value):
    return {"field": field, "op": op, "value": value}


class Env:
    """Two tenants, an analyst (``cl`` is signed in as them) and a viewer in the first, and helpers to add alerts
    and rules."""

    async def alert(self, title="Impossible travel", ip="10.1.2.3", tenant_id=None, **kw):
        async with AsyncSessionLocal() as db:
            a = Alert(**{"tenant_id": tenant_id or self.tid, "source": "Okta", "external_id": secrets.token_hex(8),
                         "title": title, "payload": {"ip": ip, "tags": ["vpn", "b"]}, "severity": "medium",
                         "status": "pending", **kw})
            db.add(a)
            await db.commit()
            return a.id

    async def rule(self, *conditions, tenant_id=None, **kw):
        async with AsyncSessionLocal() as db:
            r = SuppressionRule(tenant_id=tenant_id or self.tid, name="VPN", conditions=list(conditions), **kw)
            db.add(r)
            await db.commit()
            return r.id

    async def get(self, model, id_):
        async with AsyncSessionLocal() as db:
            return await db.get(model, id_)

    async def pending(self):
        async with AsyncSessionLocal() as db:
            return set((await db.execute(select(Alert.id).where(
                Alert.tenant_id == self.tid, Alert.status == "pending"))).scalars())

    async def audits(self, action):
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(AuditLog).where(
                AuditLog.tenant_id == self.tid, AuditLog.action == action))).scalars().all()

    async def run(self, rule_id):
        """Preview, then run: both must agree on the number."""
        p = await self.cl.get(f"{API}/{rule_id}/run-preview")
        assert p.status_code == 200, p.text
        r = await self.cl.post(f"{API}/{rule_id}/run")
        assert r.status_code == 200, r.text
        p, r = p.json(), r.json()
        assert (r["dismissed"], r["more"]) == (p["matched"], p["more"]), (p, r)
        return p, r


def scenario(fn):
    """Run an async test against a fresh Env and clean up after it."""
    def test(monkeypatch):
        async def go():
            await engine.dispose()
            e, h = Env(), secrets.token_hex(4)
            async with AsyncSessionLocal() as db:
                t, t2 = Tenant(name="run", slug=f"run-{h}-a"), Tenant(name="run", slug=f"run-{h}-b")
                users = {role: User(email=f"run-{h}-{role}@example.test", is_active=True,
                                    hashed_password=get_password_hash(secrets.token_hex(8)))
                         for role in ("analyst", "viewer")}
                db.add_all([t, t2, *users.values()])
                await db.flush()
                db.add_all([TenantMembership(user_id=u.id, tenant_id=t.id, role=role) for role, u in users.items()])
                await db.commit()
                e.tid, e.other, e.uid = t.id, t2.id, users["analyst"].id
                uids = [u.id for u in users.values()]
            try:
                e.auth = {role: {"Authorization": f"Bearer {await make_web_token(None, u, e.tid)}"}
                          for role, u in users.items()}
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t",
                                             headers=e.auth["analyst"]) as e.cl:
                    await fn(e, monkeypatch)
            finally:
                tenants = [e.tid, e.other]
                async with AsyncSessionLocal() as db:
                    for model in (AuditLog, Alert, SuppressionRule, Case):
                        await db.execute(delete(model).where(model.tenant_id.in_(tenants)))
                    await db.execute(delete(User).where(User.id.in_(uids)))
                    await db.execute(delete(Tenant).where(Tenant.id.in_(tenants)))
                    await db.commit()
                await engine.dispose()
        asyncio.run(go())
    test.__name__, test.__doc__ = fn.__name__, fn.__doc__
    return test


@scenario
async def test_run_dismisses_matching_pending_alerts(e, _):
    hits = {await e.alert(), await e.alert(title="IMPOSSIBLE TRAVEL again", ip="10.200.0.1")}
    miss = {await e.alert(ip="8.8.8.8"), await e.alert(title="Malware")}
    rid = await e.rule(c("title", "contains", "travel"), c("payload.ip", "in_cidr", "10.0.0.0/8"))

    p, r = await e.run(rid)
    assert p["matched"] == 2 and p["skipped_reopened"] == 0 and r == {"dismissed": 2, "more": False}
    assert [a["id"] for a in p["sample"]] == sorted(hits, reverse=True)  # newest first
    assert await e.pending() == miss
    a = await e.get(Alert, min(hits))
    assert (a.status, a.suppression_rule_id) == ("dismissed", rid) and f"#{rid}" in a.dismiss_reason
    rule = await e.get(SuppressionRule, rid)
    assert rule.hit_count == 2 and rule.last_hit_at

    # one audit row per alert and one for the run, all by the person who ran it
    rows = await e.audits("alert_suppressed")
    assert {x.entity_id for x in rows} == hits and {x.user_id for x in rows} == {e.uid}
    assert all(x.changes == {"rule_id": rid, "rule": "VPN", "trigger": "manual"} for x in rows)

    # a second run finds nothing, and is on record too; the used rule can no longer be deleted
    assert (await e.run(rid))[1] == {"dismissed": 0, "more": False}
    assert (await e.get(SuppressionRule, rid)).hit_count == 2
    assert sorted(x.changes["dismissed"] for x in await e.audits("run")) == [0, 2]
    assert (await e.cl.delete(f"{API}/{rid}")).status_code == 409


@scenario
async def test_run_leaves_decided_case_and_reopened_alerts_alone(e, _):
    async with AsyncSessionLocal() as db:
        case = Case(title="c", tenant_id=e.tid)
        db.add(case)
        await db.commit()
    in_case = await e.alert(case_id=case.id)
    promoted = await e.alert(status="promoted", case_id=case.id)
    by_hand = await e.alert(status="dismissed", dismiss_reason="mine")
    foreign = await e.alert(tenant_id=e.other)
    scored = await e.alert(pretriage={"verdict": "noise", "reopened": False})
    reopened = await e.alert(status="dismissed")
    assert (await e.cl.post(f"/api/v1/alerts/{reopened}/reopen")).status_code == 200
    rid = await e.rule(c("source", "equals", "okta"))

    p, r = await e.run(rid)
    assert p["matched"] == 1 and p["skipped_reopened"] == 1 and r["dismissed"] == 1
    assert [a["id"] for a in p["sample"]] == [scored]
    assert await e.pending() == {in_case, reopened}
    assert (await e.get(Alert, promoted)).status == "promoted"
    a = await e.get(Alert, by_hand)
    assert (a.dismiss_reason, a.suppression_rule_id) == ("mine", None)
    assert (await e.get(Alert, foreign)).status == "pending"


@scenario
async def test_run_matches_exactly_like_ingest(e, _):
    """The SQL that narrows the scan must never drop an alert the rule would have caught at ingest."""
    ids = [await e.alert(**kw) for kw in (
        {}, {"title": " \tImpossible travel\n"}, {"title": "100% _odd_ \\ title"}, {"title": "ÜBERWACHUNG"},
        {"title": None}, {"payload": None}, {"payload": {"ip": None, "n": 1.0, "ok": True}}, {"severity": "HIGH"})]
    rules = [
        [c("title", "equals", "impossible travel")], [c("title", "ends_with", "TRAVEL")],
        [c("title", "starts_with", "impossible")], [c("title", "contains", "100% _odd_ \\")],
        [c("title", "contains", "%")], [c("title", "equals", "überwachung")], [c("title", "not_equals", "x")],
        [c("severity", "equals", "high")], [c("payload.ok", "equals", "true")], [c("payload.n", "equals", "1.0")],
        [c("payload.tags", "contains", "vpn")],  # a list never matches as a whole...
        [c("payload.tags.0", "equals", "vpn")],  # ...only by index
        [c("payload.ip", "not_equals", "10.1.2.3")], [c("payload.ip", "in_cidr", "10.0.0.0/8")],
    ]
    alerts = [await e.get(Alert, i) for i in ids]
    counts = []
    for conds in rules:
        want = {a.id for a in alerts if suppression_service.matches(conds, suppression_service._alert_dict(a))}
        counts.append(len(want))
        assert (await e.run(await e.rule(*conds)))[1]["dismissed"] == len(want), conds
        assert await e.pending() == set(ids) - want, conds
        async with AsyncSessionLocal() as db:
            await db.execute(update(Alert).where(Alert.id.in_(ids)).values(status="pending"))
            await db.commit()
    assert counts[10] == 0 and all(n for i, n in enumerate(counts) if i != 10), counts


@scenario
async def test_run_is_capped_and_continues(e, monkeypatch):
    monkeypatch.setattr(suppression_service, "RUN_BATCH", 2)
    monkeypatch.setattr(suppression_service, "MAX_PER_RUN", 3)
    ids = [await e.alert() for _ in range(4)]
    await e.alert(title="Malware")
    ids += [await e.alert() for _ in range(2)]
    rid = await e.rule(c("title", "contains", "travel"))
    p, r = await e.run(rid)
    assert (p["matched"], p["more"]) == (3, True) and r == {"dismissed": 3, "more": True}
    assert len(p["sample"]) == 4  # the preview stopped after two of the three batches
    assert await e.pending() & set(ids) == set(ids[:3])  # the newest went first
    assert (await e.run(rid))[1] == {"dismissed": 3, "more": False}  # exactly the cap, and nothing left
    assert (await e.get(SuppressionRule, rid)).hit_count == 6


@scenario
async def test_run_rechecks_alerts_decided_meanwhile(e, monkeypatch):
    """An alert someone dismisses or reopens between the scan and the write keeps their decision."""
    dismissed, reopened, still = await e.alert(), await e.alert(), await e.alert()
    rid = await e.rule(c("title", "contains", "travel"))
    write = suppression_service._dismiss_batch

    async def late(db, ids, *args):
        assert set(ids) == {dismissed, reopened, still}
        async with AsyncSessionLocal() as other:
            await other.execute(update(Alert).where(Alert.id == dismissed).values(
                status="dismissed", dismiss_reason="mine"))
            await other.execute(update(Alert).where(Alert.id == reopened).values(pretriage={"reopened": True}))
            await other.commit()
        return await write(db, ids, *args)
    monkeypatch.setattr(suppression_service, "_dismiss_batch", late)
    r = await e.cl.post(f"{API}/{rid}/run")
    assert r.json() == {"dismissed": 1, "more": False}, r.text
    assert (await e.get(Alert, dismissed)).dismiss_reason == "mine"
    assert await e.pending() == {reopened}
    assert (await e.get(SuppressionRule, rid)).hit_count == 1


@scenario
async def test_run_needs_an_active_own_rule_and_an_analyst(e, _):
    a = await e.alert()
    cond = c("source", "equals", "okta")
    past = datetime.now(timezone.utc) - timedelta(minutes=1)
    for rid, code in ((await e.rule(cond, enabled=False), 409), (await e.rule(cond, expires_at=past), 409),
                      (await e.rule(cond, tenant_id=e.other), 404)):
        assert (await e.cl.get(f"{API}/{rid}/run-preview")).status_code == code
        assert (await e.cl.post(f"{API}/{rid}/run")).status_code == code
    rid = await e.rule(cond)
    viewer = e.auth["viewer"]
    assert (await e.cl.get(f"{API}/", headers=viewer)).status_code == 200  # signed in, and may see the rules
    assert (await e.cl.get(f"{API}/{rid}/run-preview", headers=viewer)).status_code == 403
    assert (await e.cl.post(f"{API}/{rid}/run", headers=viewer)).status_code == 403
    assert await e.pending() == {a}
