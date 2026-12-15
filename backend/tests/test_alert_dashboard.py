"""Alerts dashboard: totals over every matching alert of the organization, grouped by kind and device."""
import asyncio
import secrets
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import delete

from app.api import deps
from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models.case import Alert
from app.models.suppression_rule import SuppressionRule
from app.models.tenant import Tenant
from app.models.user import User
from app.services import pretriage as pt


def test_device_prefers_the_host_the_alert_is_about():
    assert pt.device({"agent": {"name": "wazuh-manager"}, "predecoder": {"hostname": "WS-12"}}) == "ws-12"
    assert pt.device({"agent": {"name": "ws-7"}}) == "ws-7"
    assert pt.device({"host": "b", "hostname": "a"}) == "a"
    assert pt.device({"user": "bob"}) is None and pt.device(None) is None


async def _scenario():
    await engine.dispose()
    h = secrets.token_hex(3)
    now = datetime.now(timezone.utc)
    n = 0

    def alert(tid, title, host, *, severity="low", status="pending", hours=1.0, **kw):
        nonlocal n
        n += 1
        return Alert(tenant_id=tid, source=kw.pop("source", "edr"), external_id=f"{h}-{n}", title=title, severity=severity,
                     status=status, payload={"host": host} if host else {}, created_at=now - timedelta(hours=hours), **kw)

    async with AsyncSessionLocal() as db:
        tenants = []
        try:
            t, t2 = Tenant(name="ad", slug=f"ad-{h}-a"), Tenant(name="ad", slug=f"ad-{h}-b")
            user = User(email=f"ad-{h}@example.test", hashed_password=get_password_hash(secrets.token_hex(8)), is_active=True)
            db.add_all([t, t2, user])
            await db.flush()
            tid = int(t.id)
            tenants += [tid, int(t2.id)]
            rule = SuppressionRule(tenant_id=tid, name="Scanner", conditions=[])
            db.add(rule)
            await db.flush()
            db.add_all([
                # one kind on three hosts (the title carries the host and a count), two of them high
                alert(tid, "Failed logins 12 on WS-1", "WS-1", severity="high", hours=1.5),
                alert(tid, "Failed logins 40 on WS-1", "WS-1", severity="critical", hours=2, status="promoted"),
                alert(tid, "Failed logins 3 on ws-2", "ws-2", hours=2),
                alert(tid, "Failed logins 7 on ws-3", "ws-3", hours=30),  # outside the 24 h period
                alert(tid, "Backup finished", "ws-2", hours=3, status="dismissed"),
                alert(tid, "Port scan", None, hours=3, status="dismissed", suppression_rule_id=rule.id, source="ids"),
                alert(tid, "Port scan", None, hours=3, status="dismissed", suppression_rule_id=rule.id, source="ids"),
                alert(tid, "Old and still waiting", "ws-9", hours=24 * 9),
                # the period before (24 to 48 h ago): two alerts
                alert(tid, "Backup finished", "ws-2", hours=30, status="dismissed"),
                alert(int(t2.id), "Failed logins 1 on ws-1", "ws-1", severity="high"),  # another organization
            ])
            await db.commit()
            assert await pt.stamp(db, tid) == 10 - 1 and await pt.stamp(db, tid) == 0

            app.dependency_overrides[deps.get_current_active_user] = lambda: user
            app.dependency_overrides[deps.get_effective_tenant_id] = lambda: tid
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
                params = {"received_from": (now - timedelta(hours=24)).isoformat(), "received_before": now.isoformat()}
                r = await c.get("/api/v1/alerts/dashboard", params=params)
                assert r.status_code == 200, r.text
                d = r.json()
                assert d["counters"] == {"total": 6, "previous_total": 2, "pending": 2, "pending_high": 1, "promoted": 1,
                                         "suppressed": 2, "dismissed_by_pretriage": 0, "dismissed_by_people": 1,
                                         "promoted_by_pretriage": 0}, d["counters"]
                top = d["top_detections"][0]
                assert (top["count"], top["high"], top["pending"], top["source"]) == (3, 2, 2, "edr"), d["top_detections"]
                assert top["kind"] == "edr|failed logins # on @"
                assert [(x["device"], x["count"], x["high"]) for x in d["top_devices"]] == [("ws-1", 2, 2), ("ws-2", 2, 0)]
                assert [x["device"] for x in d["top_devices_high"]] == ["ws-1"]
                assert d["by_source"] == [{"source": "edr", "count": 4}, {"source": "ids", "count": 2}]
                assert d["by_severity"] == {"low": 4, "high": 1, "critical": 1}
                assert d["suppression_rules"] == [{"rule_id": rule.id, "name": "Scanner", "count": 2}]
                assert d["bucket"] == "hour" and len(d["series"]) in (24, 25) and sum(p["total"] for p in d["series"]) == 6
                assert sum(p["high"] for p in d["series"]) == 2 and d["not_grouped_yet"] == 0
                age = d["pending_age"]  # the backlog ignores the period: the 9-day-old alert is in it
                assert (age["total"], age["over_24h"], age["1h_to_4h"]) == (4, 2, 2), age
                assert age["oldest"][0]["title"] == "Old and still waiting"

                # filters scope every widget; a long period is charted by day; the list opens what a widget shows
                r = await c.get("/api/v1/alerts/dashboard", params={**params, "source": "ids"})
                assert r.json()["counters"]["total"] == 2 and r.json()["top_devices"] == []
                week = {"received_from": (now - timedelta(days=7)).isoformat(), "received_before": now.isoformat()}
                d7 = (await c.get("/api/v1/alerts/dashboard", params=week)).json()
                assert d7["bucket"] == "day" and d7["counters"]["total"] == 8 and len(d7["series"]) == 8
                r = await c.get("/api/v1/alerts/", params={"kind": top["kind"], "received_from": params["received_from"]})
                assert len(r.json()) == 3 and {a["device"] for a in r.json()} == {"ws-1", "ws-2"}
                assert len((await c.get("/api/v1/alerts/", params={"device": "WS-2"})).json()) == 3
                # defaults to the last 24 hours; a reversed or endless period is refused
                assert (await c.get("/api/v1/alerts/dashboard")).json()["bucket"] == "hour"
                bad = {"received_from": now.isoformat(), "received_before": (now - timedelta(hours=1)).isoformat()}
                assert (await c.get("/api/v1/alerts/dashboard", params=bad)).status_code == 422
                bad = {"received_from": (now - timedelta(days=800)).isoformat()}
                assert (await c.get("/api/v1/alerts/dashboard", params=bad)).status_code == 422
        finally:
            app.dependency_overrides.clear()
            await db.rollback()
            await db.execute(delete(Alert).where(Alert.tenant_id.in_(tenants)))
            await db.execute(delete(SuppressionRule).where(SuppressionRule.tenant_id.in_(tenants)))
            await db.execute(delete(User).where(User.email == f"ad-{h}@example.test"))
            await db.execute(delete(Tenant).where(Tenant.id.in_(tenants)))
            await db.commit()
            await engine.dispose()


def test_alert_dashboard():
    asyncio.run(_scenario())
