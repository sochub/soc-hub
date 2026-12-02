"""Case closure fields: root cause, avoidable (how it was found is the case's source). Optional everywhere, validated, audited, filterable."""
from sqlalchemy import select

from app.db.session import AsyncSessionLocal
from app.models.audit_log import AuditLog
from tests.audit_fixtures import hdr, run


def test_closure_fields():
    async def body(c, w):
        admin, analyst, url = hdr(w, "admin"), hdr(w, "analyst"), f"/api/v1/cases/{w.case}"
        opts = (await c.get("/api/v1/cases/closure-options", headers=analyst)).json()
        assert "phishing" in opts["root_causes"] and opts["avoidable"] == ["yes", "no", "unknown"]

        # Closing never asks for them
        r = await c.put(url, json={"status": "closed", "outcome": "false_positive", "closing_note": "benign"}, headers=analyst)
        assert r.status_code == 200 and r.json()["root_cause"] is None, r.text

        r = await c.put(url, json={"source": "threat-hunt", "root_cause": "phishing", "root_cause_detail": " invoice lure ",
                                   "avoidable": "yes", "prevention": "MFA on the mailbox"}, headers=analyst)
        got = r.json()
        assert r.status_code == 200, r.text
        assert (got["source"], got["root_cause"], got["root_cause_detail"], got["avoidable"], got["prevention"]) == \
            ("threat-hunt", "phishing", "invoice lure", "yes", "MFA on the mailbox")
        async with AsyncSessionLocal() as db:
            changes = (await db.execute(select(AuditLog.changes).where(
                AuditLog.entity_type == "case", AuditLog.entity_id == w.case, AuditLog.action == "update")
                .order_by(AuditLog.id.desc()))).scalars().first()
        assert changes["root_cause"] == {"from": None, "to": "phishing"} and changes["avoidable"]["to"] == "yes"

        for bad in ({"avoidable": "maybe"}, {"root_cause": "solar flare"}):
            assert (await c.put(url, json=bad, headers=analyst)).status_code == 422, bad

        # The list is the organization's: admins edit it, and a case keeps a cause that was removed from it
        new = {"root_causes": ["Solar  Flare", "phishing kit"]}
        assert (await c.put("/api/v1/cases/closure-options", json=new, headers=analyst)).status_code == 403
        r = await c.put("/api/v1/cases/closure-options", json=new, headers=admin)
        assert r.json()["root_causes"] == ["solar flare", "phishing kit"], r.text
        assert (await c.put(url, json={"root_cause": "phishing", "avoidable": "no"}, headers=analyst)).status_code == 200
        assert (await c.put(url, json={"root_cause": "solar flare"}, headers=analyst)).status_code == 200
        assert (await c.put(url, json={"root_cause": "phishing"}, headers=analyst)).status_code == 422  # no longer listed

        async def ids(**params):
            return [x["id"] for x in (await c.get("/api/v1/cases/", params=params, headers=analyst)).json()]
        assert await ids(root_cause="solar flare") == [w.case] and await ids(source="threat-hunt", avoidable="no") == [w.case]
        assert await ids(avoidable="yes") == [] and w.case not in await ids(root_cause="not_set")
        # null clears a field
        assert (await c.put(url, json={"prevention": None}, headers=analyst)).json()["prevention"] is None
        # the other organization still has the built-in list
        assert "phishing" in (await c.get("/api/v1/cases/closure-options", headers=hdr(w, "admin_b"))).json()["root_causes"]
    run(body)
