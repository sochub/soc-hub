"""Central ignored lists: who may keep, read and subscribe to them, and what a subscription changes in pre-triage."""
import secrets
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from app.db.session import AsyncSessionLocal
from app.models.audit_log import AuditLog
from app.models.case import Alert
from app.models.enrichment_result import EnrichmentResult
from app.models.ignored_indicator import IgnoredIndicator, IgnoredList, IgnoredListSubscription
from app.models.ioc import IOC
from app.models.membership import TenantMembership
from app.models.user import User
from app.services import ignored_indicators as ii
from app.services import ignored_lists as il
from app.services import pretriage as pt
from tests.guest_fixtures import client, make_tenant, make_user, run
from tests.session_fixtures import make_web_token

URL = "/api/v1/ignored-lists"


async def _login(db, ids, tenant=None, role=None):
    """A member of the tenant with this role, or a super admin when no role is given."""
    u = await make_user(db, ids)
    if role:
        db.add(TenantMembership(user_id=u.id, tenant_id=tenant.id, role=role))
    else:
        await db.execute(update(User).where(User.id == u.id).values(is_super_admin=True))
    await db.commit()
    await db.refresh(u)
    return int(u.id), {"Authorization": f"Bearer {await make_web_token(db, u, tenant.id if tenant else None)}"}


def lists_run(body):
    """run(), with a unique name prefix; removes the central lists and platform audit rows it made."""
    async def wrapped(ids):
        prefix = f"wf-{secrets.token_hex(3)} "
        try:
            await body(ids, prefix)
        finally:
            async with AsyncSessionLocal() as db:
                await db.execute(delete(AuditLog).where(AuditLog.user_id.in_(ids.users or [-1])))
                await db.execute(delete(IgnoredList).where(IgnoredList.name.like(f"{prefix}%")))
                for model in (Alert, IOC, EnrichmentResult):
                    await db.execute(delete(model).where(model.tenant_id.in_(ids.tenants or [-1])))
                await db.commit()
    run(wrapped)


def test_only_super_admins_keep_lists_and_admins_subscribe():
    async def body(ids, prefix):
        async with AsyncSessionLocal() as db:
            t, other = await make_tenant(db, ids), await make_tenant(db, ids)
            tid = int(t.id)
            root, h_root = await _login(db, ids)  # no organization selected: keeping lists does not need one
            admin, h_admin = await _login(db, ids, t, "admin")
            _, h_analyst = await _login(db, ids, t, "analyst")
            _, h_viewer = await _login(db, ids, t, "viewer")
            _, h_other = await _login(db, ids, other, "admin")

        def mine(r):
            assert r.status_code == 200, r.text
            return [x for x in r.json() if x["name"].startswith(prefix)]
        async with client() as c:
            name = f"{prefix}Large CDNs"
            for h in (h_admin, h_analyst, h_viewer):
                assert (await c.post(f"{URL}/", json={"name": name}, headers=h)).status_code == 403
                assert (await c.get(f"{URL}/manage", headers=h)).status_code == 403
            r = await c.post(f"{URL}/", json={"name": name, "description": " Shared edge networks "}, headers=h_root)
            assert r.status_code == 201 and r.json()["shared"] is False and r.json()["description"] == "Shared edge networks", r.text
            lid = r.json()["id"]
            assert (await c.post(f"{URL}/", json={"name": name}, headers=h_root)).status_code == 409
            assert (await c.post(f"{URL}/", json={"name": "  "}, headers=h_root)).status_code == 422
            entry = {"pattern": "104.16.0.0/13", "note": "Example CDN"}
            r = await c.post(f"{URL}/{lid}/entries", json=entry, headers=h_root)
            assert r.status_code == 201, r.text
            eid = r.json()["id"]
            assert (await c.post(f"{URL}/{lid}/entries", json=entry, headers=h_root)).status_code == 409
            assert (await c.post(f"{URL}/999999999/entries", json=entry, headers=h_root)).status_code == 404

            # not shared yet: organizations don't see it, can't read it and can't subscribe
            assert mine(await c.get(f"{URL}/", headers=h_admin)) == []
            assert (await c.get(f"{URL}/{lid}/entries", headers=h_admin)).status_code == 404
            assert (await c.put(f"{URL}/{lid}/subscription", headers=h_admin)).status_code == 404
            assert len((await c.get(f"{URL}/{lid}/entries", headers=h_root)).json()) == 1

            r = await c.put(f"{URL}/{lid}", json={"shared": True}, headers=h_root)
            assert r.status_code == 200 and r.json()["name"] == name and r.json()["description"]  # the rest is kept
            for h in (h_admin, h_analyst, h_viewer, h_other):
                seen = mine(await c.get(f"{URL}/", headers=h))
                assert [(x["entries"], x["subscribed"], x["subscribers"]) for x in seen] == [(1, False, None)]
                assert [e["pattern"] for e in (await c.get(f"{URL}/{lid}/entries", headers=h)).json()] == ["104.16.0.0/13"]
                # sharing gives no right to change it
                assert (await c.post(f"{URL}/{lid}/entries", json=entry, headers=h)).status_code == 403
                assert (await c.put(f"{URL}/{lid}/entries/{eid}", json={"days": 1}, headers=h)).status_code == 403
                assert (await c.delete(f"{URL}/{lid}/entries/{eid}", headers=h)).status_code == 403
                assert (await c.put(f"{URL}/{lid}", json={"shared": False}, headers=h)).status_code == 403
                assert (await c.delete(f"{URL}/{lid}", headers=h)).status_code == 403
            # nor through the organization's own endpoint
            own = "/api/v1/alert-pretriage/ignored-indicators"
            assert (await c.delete(f"{own}/{eid}", headers=h_admin)).status_code == 404
            assert (await c.get(own, headers=h_admin)).json() == []

            for h in (h_analyst, h_viewer):
                assert (await c.put(f"{URL}/{lid}/subscription", headers=h)).status_code == 403
            for _ in range(2):  # twice is once
                r = await c.put(f"{URL}/{lid}/subscription", headers=h_admin)
                assert r.status_code == 200 and r.json()["subscribed"] is True
            assert mine(await c.get(f"{URL}/", headers=h_other))[0]["subscribed"] is False
            assert mine(await c.get(f"{URL}/manage", headers=h_root))[0]["subscribers"] == 1
            assert (await c.delete(f"{URL}/{lid}/subscription", headers=h_analyst)).status_code == 403
            assert (await c.delete(f"{URL}/{lid}/subscription", headers=h_other)).status_code == 404

            # sharing ends: the subscriber still sees that it subscribes, and can leave; nobody else sees the list
            assert (await c.put(f"{URL}/{lid}", json={"shared": False}, headers=h_root)).status_code == 200
            assert [(x["shared"], x["subscribed"]) for x in mine(await c.get(f"{URL}/", headers=h_admin))] == [(False, True)]
            assert mine(await c.get(f"{URL}/", headers=h_other)) == []
            assert (await c.delete(f"{URL}/{lid}/subscription", headers=h_admin)).status_code == 204
            assert mine(await c.get(f"{URL}/", headers=h_admin)) == []
            assert (await c.delete(f"{URL}/{lid}", headers=h_root)).status_code == 204
        async with AsyncSessionLocal() as db:
            assert (await db.execute(select(IgnoredIndicator.id).where(IgnoredIndicator.id == eid))).first() is None
            rows = (await db.execute(select(AuditLog).where(
                AuditLog.category == "change", AuditLog.user_id.in_([root, admin])).order_by(AuditLog.id))).scalars().all()
            assert [(r.tenant_id, r.entity_type, r.action) for r in rows] == [
                (None, "ignored_list", "create"), (None, "ignored_indicator", "create"), (None, "ignored_list", "update"),
                (tid, "ignored_list", "subscribe"), (None, "ignored_list", "update"), (tid, "ignored_list", "unsubscribe"),
                (None, "ignored_list", "delete")]
            assert rows[1].changes["list_id"] == lid
    lists_run(body)


def test_a_subscription_follows_the_list():
    async def body(ids, prefix):
        now = datetime.now(timezone.utc)
        cfg = {"mode": "score", "promote_at": 85, "dismiss_at": 85, "enabled_at": (now - timedelta(hours=1)).isoformat()}
        async with AsyncSessionLocal() as db:
            await make_tenant(db, ids), await make_tenant(db, ids)
            user = int((await make_user(db, ids)).id)
            tid, other = ids.tenants
            shared, private = IgnoredList(name=f"{prefix}CDN", shared=True), IgnoredList(name=f"{prefix}Draft", shared=False)
            db.add_all([shared, private])
            await db.flush()
            sid, pid = int(shared.id), int(private.id)
            later = now + timedelta(days=9)
            db.add_all([IgnoredIndicator(list_id=sid, pattern="*.cdn-example.net", note="n", expires_at=later),
                        IgnoredIndicator(list_id=sid, pattern="9.9.9.9", note="n", expires_at=now - timedelta(days=1)),
                        IgnoredIndicator(list_id=pid, pattern="8.8.8.8", note="n", expires_at=None),
                        IgnoredListSubscription(tenant_id=tid, list_id=sid), IgnoredListSubscription(tenant_id=tid, list_id=pid),
                        *[EnrichmentResult(tenant_id=x, indicator_type="domain", indicator_value="edge.cdn-example.net",
                                           source="virustotal", status="ok", verdict="malicious") for x in (tid, other)]])
            await db.commit()
            # shared and unexpired only, and only for the subscriber
            assert await il.shared_patterns(db, tid, now) == {"*.cdn-example.net": f"{prefix}CDN"}
            assert await il.shared_patterns(db, other, now) == {} and await ii.active_patterns(db, tid, now) == []

            async def verdict(tenant_id):
                await db.execute(delete(Alert).where(Alert.tenant_id == tenant_id))
                a = Alert(tenant_id=tenant_id, source="edr", external_id=secrets.token_hex(4), title="DNS query", severity="low",
                          payload={"query": "edge.cdn-example.net"}, status="pending", created_at=now - timedelta(minutes=5))
                db.add(a)
                await db.commit()
                await pt.sweep_tenant(db, tenant_id, cfg, now=now)
                await db.refresh(a)
                return a.pretriage["verdict"], a.pretriage["signals"]["ignored"]
            assert await verdict(other) == ("malicious", [])
            assert await verdict(tid) == (None, [f"edge.cdn-example.net (*.cdn-example.net, list {prefix}CDN)"])

            # somebody else keeps the list, so it can't silence an IOC of the organization; its own entry can
            ioc = IOC(tenant_id=tid, ioc_type="domain", value="edge.cdn-example.net", status="active")
            db.add(ioc)
            await db.commit()
            assert await verdict(tid) == ("malicious", [])
            db.add(IgnoredIndicator(tenant_id=tid, pattern="*.cdn-example.net", note="own", expires_at=later))
            await db.commit()
            assert await verdict(tid) == (None, ["edge.cdn-example.net (*.cdn-example.net)"])  # and it is the one named
            await db.execute(delete(IgnoredIndicator).where(IgnoredIndicator.tenant_id == tid))
            await db.execute(update(IOC).where(IOC.tenant_id == tid).values(status="whitelisted"))
            await db.commit()
            assert (await verdict(tid))[0] is None  # an IOC that is not active says nothing

            # no copy: an expiry in the list, and the end of sharing, reach the subscriber at once
            await db.execute(update(IgnoredIndicator).where(IgnoredIndicator.list_id == sid).values(expires_at=now - timedelta(seconds=1)))
            await db.commit()
            assert (await verdict(tid))[0] == "malicious"
            await db.execute(update(IgnoredIndicator).where(IgnoredIndicator.list_id == sid).values(expires_at=later))
            await il.update_list(db, row=await il.get_list(db, sid, shared_only=True), user_id=user, data={"shared": False})
            await db.commit()
            assert (await verdict(tid))[0] == "malicious"
    lists_run(body)


def test_limits_names_and_ownership(monkeypatch):
    async def body(ids, prefix):
        async with AsyncSessionLocal() as db:
            await make_tenant(db, ids)
            tid, user = ids.tenants[0], int((await make_user(db, ids)).id)
            a = await il.create_list(db, user_id=user, author_tenant_id=None, name=f"{prefix}A", description="", shared=False)
            await il.create_list(db, user_id=user, author_tenant_id=None, name=f"{prefix}B", description=None, shared=False)
            await db.commit()
            aid = int(a.id)
        async with client() as c, AsyncSessionLocal() as db:
            _, h_root = await _login(db, ids)
            r = await c.put(f"{URL}/{aid}", json={"name": f"{prefix}B"}, headers=h_root)
            assert r.status_code == 409 and "already exists" in r.json()["detail"], r.text
            r = await c.put(f"{URL}/{aid}", json={"name": None, "description": None, "shared": None}, headers=h_root)
            assert r.status_code == 200 and r.json()["name"] == f"{prefix}A" and r.json()["shared"] is False
            monkeypatch.setattr(il, "MAX_LISTS", 2)
            assert (await c.post(f"{URL}/", json={"name": f"{prefix}C"}, headers=h_root)).status_code == 409
        for bad in ({}, {"tenant_id": tid, "list_id": aid}):  # an entry has exactly one owner, also in the database
            with pytest.raises(ValueError):
                ii._owned_by(bad.get("tenant_id"), bad.get("list_id"))
            async with AsyncSessionLocal() as db:
                db.add(IgnoredIndicator(pattern="1.1.1.1", note="n", expires_at=datetime.now(timezone.utc), **bad))
                with pytest.raises(IntegrityError):
                    await db.flush()
                await db.rollback()
    lists_run(body)


def test_a_list_names_its_author_and_their_organization():
    async def body(ids, prefix):
        async with AsyncSessionLocal() as db:
            home, reader = await make_tenant(db, ids), await make_tenant(db, ids)
            root, h_root = await _login(db, ids, home)
            _, h_nowhere = await _login(db, ids)
            _, h_reader = await _login(db, ids, reader, "admin")
            home.name = f"{prefix}Home"
            await db.execute(update(User).where(User.id == root).values(full_name="Robin Example"))
            await db.commit()
            email = (await db.execute(select(User.email).where(User.id == root))).scalar_one()
        async with client() as c:
            def subscribed(r):
                return [x["subscribed"] for x in r.json() if x["name"].startswith(prefix)]
            for name, h in (("A", h_root), ("B", h_nowhere)):
                r = await c.post(f"{URL}/", json={"name": prefix + name, "shared": True}, headers=h)
                assert r.status_code == 201 and r.json()["show_author"] is False, r.text

            # the management view says whether the selected organization subscribes
            lid = next(x["id"] for x in (await c.get(f"{URL}/", headers=h_root)).json() if x["name"] == f"{prefix}A")
            assert (await c.put(f"{URL}/{lid}/subscription", headers=h_root)).status_code == 200
            assert subscribed(await c.get(f"{URL}/manage", headers=h_root)) == [True, False]
            assert subscribed(await c.get(f"{URL}/manage", headers=h_nowhere)) == [False, False]

            async def authors():
                r = await c.get(f"{URL}/", headers=h_reader)
                assert "@" not in r.text and email not in r.text  # another organization never gets an address
                return [(x["author"], x["author_organization"]) for x in r.json() if x["name"].startswith(prefix)]
            # hidden from organizations until a super admin shows it; super admins see it either way
            assert await authors() == [(None, None), (None, None)]
            seen = [(x["author"], x["author_organization"]) for x in (await c.get(f"{URL}/manage", headers=h_nowhere)).json()
                    if x["name"].startswith(prefix)]
            assert seen == [("Robin Example", f"{prefix}Home"), (None, None)]
            r = await c.put(f"{URL}/{lid}", json={"show_author": True}, headers=h_reader)
            assert r.status_code == 403
            r = await c.put(f"{URL}/{lid}", json={"show_author": True}, headers=h_root)
            assert r.status_code == 200 and r.json()["show_author"] is True and r.json()["shared"] is True
            # no name on the account, no organization selected: left empty rather than guessed
            assert await authors() == [("Robin Example", f"{prefix}Home"), (None, None)]
            # it follows a rename, and the list outlives its author
            async with AsyncSessionLocal() as db:
                await db.execute(update(User).where(User.id == root).values(full_name="Robin Renamed"))
                await db.commit()
            assert (await authors())[0] == ("Robin Renamed", f"{prefix}Home")
            async with AsyncSessionLocal() as db:
                await db.execute(delete(AuditLog).where(AuditLog.user_id == root))
                await db.execute(delete(User).where(User.id == root))
                await db.commit()
            assert (await authors())[0] == (None, f"{prefix}Home")
            assert (await c.put(f"{URL}/{lid}", json={"show_author": False}, headers=h_nowhere)).status_code == 200
            assert (await authors())[0] == (None, None)
    lists_run(body)


def test_subscribers_see_in_their_own_audit_log_what_changed():
    async def body(ids, prefix):
        async with AsyncSessionLocal() as db:
            t, other = await make_tenant(db, ids), await make_tenant(db, ids)
            root, h_root = await _login(db, ids)
            _, h_admin = await _login(db, ids, t, "admin")
            _, h_other = await _login(db, ids, other, "admin")
        async with client() as c:
            lid = (await c.post(f"{URL}/", json={"name": f"{prefix}CDN", "shared": True}, headers=h_root)).json()["id"]
            assert (await c.put(f"{URL}/{lid}/subscription", headers=h_admin)).status_code == 200

            async def change(method, path, body=None):
                r = await c.request(method, f"{URL}/{lid}{path}", headers=h_root, **({"json": body} if body else {}))
                assert r.status_code < 300, r.text
                return r.json() if r.content else None
            eid = (await change("POST", "/entries", {"pattern": "9.9.9.9", "note": "Resolver"}))["id"]
            await change("PUT", f"/entries/{eid}", {"note": "Public resolver"})        # rates nothing differently: not reported
            await change("PUT", f"/entries/{eid}", {"days": None})
            await change("PUT", "", {"name": f"{prefix}Edge", "description": "internal", "show_author": False})
            await change("PUT", "", {"shared": False})
            await change("POST", "/entries", {"pattern": "8.8.8.8", "note": "while not shared"})  # no effect: not reported
            await change("PUT", "", {"shared": True})
            await change("DELETE", f"/entries/{eid}")
            await change("DELETE", "")

            async def log(h):
                r = await c.get("/api/v1/audit-logs", params={"entity_type": "ignored_list", "limit": 200}, headers=h)
                assert r.status_code == 200, r.text
                return [i for i in reversed(r.json()["items"]) if i["category"] == "change" and i["entity_id"] == lid]
            rows = await log(h_admin)
            assert [i["action"] for i in rows] == ["subscribe", "entry_added", "entry_renewed", "renamed", "unshared", "shared",
                                                   "entry_deleted", "deleted"]
            assert rows[1]["changes"]["pattern"] == "9.9.9.9" and rows[1]["changes"]["list"] == f"{prefix}CDN"
            assert rows[2]["changes"]["expires_at"]["to"] is None
            assert all(i["actor"] == "super_admin" and i["user"] is None and not i.get("user_email") for i in rows[1:])
            assert await log(h_other) == []      # it doesn't subscribe
        async with AsyncSessionLocal() as db:
            mine = (await db.execute(select(AuditLog).where(
                AuditLog.tenant_id.is_(None), AuditLog.user_id == root, AuditLog.category == "change",
                AuditLog.action == "delete", AuditLog.entity_type == "ignored_list"))).scalars().one()
            assert (mine.changes["entries"], mine.changes["subscribers"]) == (1, 1)
    lists_run(body)


def test_nothing_about_the_author_or_an_unshared_list_leaks():
    async def body(ids, prefix):
        async with AsyncSessionLocal() as db:
            t = await make_tenant(db, ids)
            root, h_root = await _login(db, ids)
            _, h_admin = await _login(db, ids, t, "admin")
        async with client() as c:
            lid = (await c.post(f"{URL}/", json={"name": f"{prefix}CDN", "shared": True}, headers=h_root)).json()["id"]
            await c.post(f"{URL}/{lid}/entries", json={"pattern": "9.9.9.9", "note": "Resolver"}, headers=h_root)
            # an id would tell lists of the same author apart from others, whatever show_author says
            assert (await c.get(f"{URL}/{lid}/entries", headers=h_admin)).json()[0]["created_by"] is None
            assert (await c.get(f"{URL}/{lid}/entries", headers=h_root)).json()[0]["created_by"] == root
            assert (await c.put(f"{URL}/{lid}/subscription", headers=h_admin)).status_code == 200
            await c.put(f"{URL}/{lid}", json={"shared": False, "description": "internal draft", "show_author": True}, headers=h_root)
            seen = next(x for x in (await c.get(f"{URL}/", headers=h_admin)).json() if x["id"] == lid)
            assert (seen["shared"], seen["description"], seen["entries"], seen["author"]) == (False, None, 0, None)
            assert (await c.get(f"{URL}/{lid}/entries", headers=h_admin)).status_code == 404
            for bad in ("a\nb", "a\x00b"):
                assert (await c.post(f"{URL}/", json={"name": bad}, headers=h_root)).status_code == 422
                assert (await c.put(f"{URL}/{lid}", json={"description": bad}, headers=h_root)).status_code == 422
    lists_run(body)
