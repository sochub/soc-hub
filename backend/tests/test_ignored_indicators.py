"""Ignored indicators: what an entry covers, its API (real memberships), and what pre-triage does with it."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select, update

from app.db.session import AsyncSessionLocal
from app.models.artifact import Artifact, ArtifactType
from app.models.audit_log import AuditLog
from app.models.case import Alert
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.enrichment_result import EnrichmentResult
from app.models.ignored_indicator import IgnoredIndicator
from app.models.ioc import IOC
from app.models.membership import TenantMembership
from app.models.tenant import Tenant
from app.services import ignored_indicators as ii
from app.services import pretriage as pt
from tests.guest_fixtures import client, make_case, make_tenant, make_user, run
from tests.session_fixtures import make_web_token

URL = "/api/v1/alert-pretriage/ignored-indicators"


@pytest.mark.parametrize("raw,stored", [
    (" 104.16.0.1 ", "104.16.0.1"), ("104.16.0.1/32", "104.16.0.1"), ("104.23.9.9/13", "104.16.0.0/13"),
    ("CDN.Example.net.", "cdn.example.net"), ("*.CDN.example.net", "*.cdn.example.net"), ("8.0.0.0/8", "8.0.0.0/8"),
])
def test_pattern_is_stored_in_one_spelling(raw, stored):
    assert ii.normalise_pattern(raw) == stored


@pytest.mark.parametrize("raw", [
    "", "*", "*.*", "*.com", "com", "*.co.uk", "co.uk", "0.0.0.0/0", "0.0.0.0/1", "104.0.0.0/7", "2606:4700::/32", "::/0",
    "cdn.*.net", "a*.example.net", "[a-z].example.net", "https://cdn.example.net/x", "cdn.example.net/x", "1.2.3", "a" * 64,
])
def test_too_broad_or_unreadable_patterns_are_refused(raw):
    with pytest.raises(ValueError):
        ii.normalise_pattern(raw)


def test_what_an_entry_covers():
    def found(*pairs):
        return [{"artifact_type": t, "value": v} for t, v in pairs]
    patterns = ["104.16.0.0/13", "104.16.1.0/24", "9.9.9.9", "*.cdn.example.net", "cdn.example.org"]
    assert ii.covering(found(("ip", "104.16.1.7"), ("ip", "104.23.255.255"), ("ip", "9.9.9.9")), patterns) == {
        "104.16.1.7": "104.16.1.0/24", "104.23.255.255": "104.16.0.0/13", "9.9.9.9": "9.9.9.9"}
    assert ii.covering(found(("domain", "a.b.cdn.example.net"), ("domain", "cdn.example.org")), patterns) == {
        "a.b.cdn.example.net": "*.cdn.example.net", "cdn.example.org": "cdn.example.org"}
    # the neighbours: outside the range, the bare domain of a wildcard, a subdomain of a plain entry, a look-alike
    assert ii.covering(found(("ip", "104.24.0.0"), ("domain", "cdn.example.net"), ("domain", "x.cdn.example.org"),
                             ("domain", "evilcdn.example.net")), patterns) == {}
    # never a URL, a hash or an address book entry on a listed host
    assert ii.covering(found(("url", "https://a.cdn.example.net/x.exe"), ("url", "https://104.16.1.7/x"),
                             ("file_hash", "a" * 64), ("email", "x@cdn.example.org")), patterns) == {}
    assert ii.covering(found(("ip", "104.16.1.7")), []) == {}


def test_ignored_never_helps_a_dismissal():
    noise = {"seen": 40, "dismissed": 6, "dismiss_days": 3, "promoted": 0}
    act = {"mode": "act", "promote_at": 85, "dismiss_at": 85}
    assert pt.action_for(pt.decide("low", noise), "low", noise, act) == "dismiss"
    s = {**noise, "ignored": ["104.16.1.7 (104.16.0.0/13)"]}
    result = pt.decide("low", s)
    assert pt.action_for(result, "low", s, act) is None
    assert any("104.16.1.7 (104.16.0.0/13)" in r for r in result["reasons"])


async def _member(db, ids, tenant, role):
    u = await make_user(db, ids)
    db.add(TenantMembership(user_id=u.id, tenant_id=tenant.id, role=role))
    await db.commit()
    return u, {"Authorization": f"Bearer {await make_web_token(db, u, tenant.id)}"}


def test_api_roles_tenancy_expiry_and_audit(monkeypatch):
    async def body(ids):
        async with AsyncSessionLocal() as db:
            t, other = await make_tenant(db, ids), await make_tenant(db, ids)
            admin, h_admin = await _member(db, ids, t, "admin")
            _, h_analyst = await _member(db, ids, t, "analyst")
            _, h_viewer = await _member(db, ids, t, "viewer")
            _, h_other = await _member(db, ids, other, "admin")
        async with client() as c:
            new = {"pattern": "104.16.0.0/13", "note": "Example CDN"}
            assert (await c.get(URL)).status_code == 401
            for h in (h_analyst, h_viewer):
                assert (await c.post(URL, json=new, headers=h)).status_code == 403
            r = await c.post(URL, json=new, headers=h_admin)
            assert r.status_code == 201, r.text
            eid, left = r.json()["id"], datetime.fromisoformat(r.json()["expires_at"]) - datetime.now(timezone.utc)
            assert timedelta(days=89, hours=23) < left <= timedelta(days=90)
            assert r.json()["created_by"] == admin.id

            # the same range spelled differently, with no half-written audit row
            r = await c.post(URL, json={"pattern": "104.17.1.1/13", "note": "again"}, headers=h_admin)
            assert r.status_code == 409 and "already on the list" in r.json()["detail"]
            for bad in ({**new, "pattern": "*.com"}, {**new, "pattern": "8.8.8.8", "note": "  "},
                        {**new, "pattern": "8.8.8.8", "note": "a\nb"}, {**new, "pattern": "8.8.8.8", "note": "a\x00b"}, {"pattern": "8.8.8.8"},
                        {**new, "pattern": "8.8.8.8", "days": 0}, {**new, "pattern": "8.8.8.8", "days": 366}):
                assert (await c.post(URL, json=bad, headers=h_admin)).status_code == 422, bad

            # everyone in the organization reads it; another organization neither sees nor changes it
            for h in (h_analyst, h_viewer):
                assert [e["pattern"] for e in (await c.get(URL, headers=h)).json()] == ["104.16.0.0/13"]
                assert (await c.put(f"{URL}/{eid}", json={"days": 5}, headers=h)).status_code == 403
                assert (await c.delete(f"{URL}/{eid}", headers=h)).status_code == 403
            assert (await c.get(URL, headers=h_other)).json() == []
            assert (await c.put(f"{URL}/{eid}", json={"days": 5}, headers=h_other)).status_code == 404
            assert (await c.delete(f"{URL}/{eid}", headers=h_other)).status_code == 404
            assert (await c.post(URL, json=new, headers=h_other)).status_code == 201  # its own list

            # an expired entry stays listed without effect, until a person renews it
            async with AsyncSessionLocal() as db:
                now = datetime.now(timezone.utc)
                await db.execute(update(IgnoredIndicator).where(IgnoredIndicator.id == eid).values(
                    expires_at=now - timedelta(minutes=1)))
                await db.commit()
                assert await ii.active_patterns(db, t.id, now) == []
            assert len((await c.get(URL, headers=h_admin)).json()) == 1
            r = await c.put(f"{URL}/{eid}", json={"note": "Example CDN, edge"}, headers=h_admin)
            assert datetime.fromisoformat(r.json()["expires_at"]) < datetime.now(timezone.utc)  # a new note renews nothing
            r = await c.put(f"{URL}/{eid}", json={"days": 30}, headers=h_admin)
            assert r.status_code == 200 and r.json()["note"] == "Example CDN, edge"
            async with AsyncSessionLocal() as db:
                assert await ii.active_patterns(db, t.id, datetime.now(timezone.utc)) == ["104.16.0.0/13"]

            # never is something a person has to say: explicit null, not a missing field
            r = await c.put(f"{URL}/{eid}", json={"days": None}, headers=h_admin)
            assert r.status_code == 200 and r.json()["expires_at"] is None
            assert (await c.put(f"{URL}/{eid}", json={"note": "Example CDN, edge"}, headers=h_admin)).json()["expires_at"] is None
            async with AsyncSessionLocal() as db:
                far = datetime.now(timezone.utc) + timedelta(days=9999)
                assert await ii.active_patterns(db, t.id, far) == ["104.16.0.0/13"]
            r = await c.post(URL, json={"pattern": "9.9.9.9", "note": "Resolver", "days": 5}, headers=h_admin)
            assert [e["pattern"] for e in (await c.get(URL, headers=h_admin)).json()] == ["9.9.9.9", "104.16.0.0/13"]
            assert (await c.delete(f"{URL}/{r.json()['id']}", headers=h_admin)).status_code == 204
            r = await c.post(URL, json={"pattern": "9.9.9.9", "note": "Resolver", "days": None}, headers=h_admin)
            assert r.status_code == 201 and r.json()["expires_at"] is None
            assert (await c.delete(f"{URL}/{r.json()['id']}", headers=h_admin)).status_code == 204

            monkeypatch.setattr(ii, "MAX_ENTRIES", 1)
            r = await c.post(URL, json={"pattern": "9.9.9.9", "note": "Resolver"}, headers=h_admin)
            assert r.status_code == 409 and "full" in r.json()["detail"]
            assert (await c.delete(f"{URL}/{eid}", headers=h_admin)).status_code == 204
            assert (await c.get(URL, headers=h_admin)).json() == []
        async with AsyncSessionLocal() as db:
            rows = (await db.execute(select(AuditLog).where(
                AuditLog.tenant_id == t.id, AuditLog.entity_type == "ignored_indicator", AuditLog.category == "change",
                AuditLog.entity_id == eid)
                .order_by(AuditLog.id))).scalars().all()
            assert [(r.action, r.user_id) for r in rows] == [(a, admin.id) for a in ("create", "update", "update", "update", "delete")]
            assert all(r.changes["pattern"] == "104.16.0.0/13" for r in rows) and "expires_at" in rows[2].changes
            assert rows[3].changes["expires_at"]["from"] and rows[3].changes["expires_at"]["to"] is None
    run(body)


def test_sweep_does_not_count_a_listed_indicator():
    async def body(ids):
        now = datetime.now(timezone.utc)
        cfg = {"mode": "score", "promote_at": 85, "dismiss_at": 85, "enabled_at": (now - timedelta(hours=1)).isoformat()}
        async with AsyncSessionLocal() as db:
            t, other = await make_tenant(db, ids), await make_tenant(db, ids)
            case = await make_case(db, ids, t)
            tid, case_id = ids.tenants[0], ids.cases[0]  # plain ints: a rollback expires the ORM objects
            art = Artifact(artifact_type=ArtifactType.IP, value="104.16.1.7", tenant_id=tid)
            db.add(art)
            await db.flush()
            db.add_all([
                CaseArtifact(case_id=case_id, artifact_id=art.id),
                CaseAsset(case_id=case_id, tenant_id=tid, name="srv-9", asset_type="host"),
                IOC(tenant_id=tid, ioc_type="domain", value="edge.cdn-example.net", status="active"),
                IOC(tenant_id=tid, ioc_type="domain", value="c2-example.net", status="active"),
                IOC(tenant_id=tid, ioc_type="url", value="https://edge.cdn-example.net/x.exe", status="active"),
                EnrichmentResult(tenant_id=tid, indicator_type="ip", indicator_value="104.16.2.2", source="virustotal",
                                 status="ok", verdict="malicious"),
                # another organization's list never applies here
                IgnoredIndicator(tenant_id=ids.tenants[1], pattern="c2-example.net", note="n", expires_at=now + timedelta(days=9)),
            ])
            payloads = {
                "case": {"dst_ip": "104.16.1.7"},
                "ioc": {"query": "edge.cdn-example.net"},
                "enriched": {"dst_ip": "104.16.2.2"},
                "url": {"url": "https://edge.cdn-example.net/x.exe"},
                "both": {"query": "edge.cdn-example.net", "next": "c2-example.net"},
                "host": {"dst_ip": "104.16.1.7", "host": "srv-9"},
                "clean": {"dst_ip": "104.16.9.9"},
            }

            async def sweep():
                await db.execute(delete(Alert).where(Alert.tenant_id == tid))
                rows = {k: Alert(tenant_id=tid, source="edr", external_id=f"{ids.h}-{k}", title=f"Connection {k}", payload=p,
                                 severity="low", status="pending", created_at=now - timedelta(minutes=5))
                        for k, p in payloads.items()}
                db.add_all(rows.values())
                await db.commit()
                await pt.sweep_tenant(db, tid, cfg, now=now)
                out = {}
                for k, a in rows.items():
                    await db.refresh(a)
                    out[k] = a.pretriage
                return out
            try:
                before = await sweep()
                assert {k: v["verdict"] for k, v in before.items()} == {
                    "case": "suspicious", "ioc": "malicious", "enriched": "malicious", "url": "malicious",
                    "both": "malicious", "host": "suspicious", "clean": None}

                entries = [IgnoredIndicator(tenant_id=tid, pattern=p, note="CDN", expires_at=now + timedelta(days=1))
                           for p in ("104.16.0.0/13", "*.cdn-example.net")]
                db.add_all(entries)
                await db.commit()
                after = await sweep()
                assert {k: v["verdict"] for k, v in after.items()} == {
                    "case": None, "ioc": None, "enriched": None,       # nothing else to go on: the model or a person decides
                    "url": "malicious", "both": "malicious", "host": "suspicious", "clean": None}
                assert after["case"]["signals"]["open_case_id"] is None
                assert after["case"]["signals"]["ignored"] == ["104.16.1.7 (104.16.0.0/13)"]
                assert after["both"]["signals"]["intel"] == ["c2-example.net"]
                assert after["host"]["signals"]["open_case_id"] == case_id
                assert any("edge.cdn-example.net (*.cdn-example.net)" in r for r in after["ioc"]["reasons"])
                assert after["clean"]["signals"]["ignored"] == []      # listed, but it matched nothing: not worth a reason

                await db.execute(update(IgnoredIndicator).where(IgnoredIndicator.tenant_id == tid).values(
                    expires_at=now - timedelta(seconds=1)))
                await db.commit()
                assert {k: v["verdict"] for k, v in (await sweep()).items()} == {k: v["verdict"] for k, v in before.items()}
            finally:
                await db.rollback()
                for model in (Alert, IOC, EnrichmentResult, CaseAsset):
                    await db.execute(delete(model).where(model.tenant_id == tid))
                await db.commit()
    run(body)


def test_score_and_act_with_a_listed_indicator():
    """The whole path in mode "act": no longer pulled into the open case, and never dismissed because of the list."""
    async def body(ids):
        now = datetime.now(timezone.utc)
        cfg = {"mode": "act", "promote_at": 85, "dismiss_at": 85, "enabled_at": (now - timedelta(hours=1)).isoformat()}
        async with AsyncSessionLocal() as db:
            tid = int((await make_tenant(db, ids)).id)
            uid = int((await make_user(db, ids)).id)
            case_id = int((await make_case(db, ids, await db.get(Tenant, tid))).id)
            art = Artifact(artifact_type=ArtifactType.IP, value="104.16.1.7", tenant_id=tid)
            db.add(art)
            await db.flush()
            db.add(CaseArtifact(case_id=case_id, artifact_id=art.id))

            def alert(key, title, ip, status="pending", age=timedelta(minutes=5)):
                return Alert(tenant_id=tid, source="edr", external_id=f"{ids.h}-{key}", title=title, severity="low",
                             payload={"dst_ip": ip}, status=status, created_at=now - age)
            # people dismissed this kind of alert often enough for pre-triage to repeat it
            habit = [alert(f"h{i}", "Backup finished", "192.0.2.1", "dismissed", timedelta(days=2 + i // 2)) for i in range(6)]
            db.add_all(habit)
            await db.flush()
            db.add_all([AuditLog(category="change", entity_type="alert", entity_id=a.id, action="alert_dismissed",
                                 tenant_id=tid, user_id=uid, created_at=a.created_at) for a in habit])
            await db.commit()

            async def sweep(run):
                rows = {"cdn": alert(f"{run}-cdn", f"Connection {run}", "104.16.1.7"),
                        "habit": alert(f"{run}-habit", "Backup finished", "192.0.2.1"),
                        "habit_cdn": alert(f"{run}-habit-cdn", "Backup finished", "104.16.1.7")}
                db.add_all(rows.values())
                await db.commit()
                await pt.sweep_tenant(db, tid, cfg, now=now)
                for a in rows.values():
                    await db.refresh(a)
                return {k: (a.status, a.case_id) for k, a in rows.items()}
            try:
                assert await sweep("before") == {"cdn": ("promoted", case_id), "habit": ("dismissed", None),
                                                 "habit_cdn": ("promoted", case_id)}
                db.add(IgnoredIndicator(tenant_id=tid, pattern="104.16.0.0/13", note="CDN", expires_at=None))
                await db.commit()
                assert await sweep("after") == {"cdn": ("pending", None), "habit": ("dismissed", None),
                                                "habit_cdn": ("pending", None)}
            finally:
                await db.rollback()
                await db.execute(delete(Alert).where(Alert.tenant_id == tid))
                await db.commit()
    run(body)
