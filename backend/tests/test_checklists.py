"""Investigation checklists: parsing, matching, that an answer without real evidence is unknown, the organization's
own lists, and the analyst's checklist as tasks."""
import pytest

from app.services import checklists as ck
from tests.audit_fixtures import hdr, run

PHISH = next(c for c in ck.BUILTIN if c["key"] == "phishing")


def test_builtin_and_matching():
    assert {c["key"] for c in ck.BUILTIN} >= {"phishing", "stolen-credentials", "malware", "data-exposure",
                                              "suspicious-cloud-activity", "vulnerability-exploitation"}
    assert ck.match(ck.BUILTIN, "Phishing email reported by finance", "invoice link", [])["key"] == "phishing"
    assert ck.match(ck.BUILTIN, "Beacon from WS-12", "trojan executable ran", ["malware"])["key"] == "malware"
    assert ck.match(ck.BUILTIN, "Printer out of toner", "", []) is None
    own = ck.parse("## Lost laptop\nkeywords: laptop, stolen device\n- Was the disk encrypted?\n- Was it locked remotely?")
    assert own[0]["key"] == "lost-laptop" and ck.match(own, "Laptop left in a taxi", "", [])["questions"][1] == "Was it locked remotely?"
    for bad in ("- question without a list", "## Empty", "## A\nnonsense line", "## A\n- q\n## A\n- q"):
        with pytest.raises(ValueError):
            ck.parse(bad)


def test_an_answer_needs_evidence_that_is_in_the_case():
    sources = [{"kind": "description", "text": "Three people in finance received an invoice email."},
               {"kind": "event", "id": 14, "text": "Proxy log: one workstation fetched the link at 09:03 UTC."}]
    result = ck.settle(PHISH, [
        {"n": 1, "answer": "Three people in finance", "evidence": "Three people in finance received"},
        {"n": 2, "answer": "Yes, one workstation", "evidence": "Proxy log: one workstation... at 09:03 UTC"},
        {"n": 3, "answer": "Yes, a password was typed", "evidence": "the user typed the password"},  # not in the case
        {"n": 4, "answer": "Unknown. The case does not say.", "evidence": "Three people in finance received"},
    ], sources)
    items = result["items"]
    assert [bool(i["answer"]) for i in items] == [True, True, False, False]
    assert (items[1]["source"], items[1]["source_id"]) == ("event", 14) and items[0]["source"] == "description"
    assert (result["answered"], result["total"], result["confidence"]) == (2, 4, "medium")
    assert ck.settle(PHISH, [], sources)["confidence"] == "low"
    assert "-> unknown" in ck.digest(result) and "-> Three people in finance" in ck.digest(result)


def test_organization_lists_and_checklist_as_tasks():
    async def body(c, w):
        admin, analyst = hdr(w, "admin"), hdr(w, "analyst")
        got = (await c.get("/api/v1/cases/checklists", headers=analyst)).json()
        assert got["custom"] is False and got["types"][0]["key"] == "phishing"
        own = "## Lost laptop\nkeywords: audit\n- Was the disk encrypted?\n- Was it locked remotely?"
        assert (await c.put("/api/v1/cases/checklists", json={"text": own}, headers=analyst)).status_code == 403
        assert (await c.put("/api/v1/cases/checklists", json={"text": "nonsense"}, headers=admin)).status_code == 422
        saved = (await c.put("/api/v1/cases/checklists", json={"text": own}, headers=admin)).json()
        assert saved["custom"] and [t["key"] for t in saved["types"]] == ["lost-laptop"]
        fit = (await c.get("/api/v1/cases/checklists", params={"case_id": w.case}, headers=analyst)).json()
        assert fit["suggested"] == "lost-laptop"  # the fixture's case is titled "audit-case"
        # the other organization still has the built-in lists
        assert (await c.get("/api/v1/cases/checklists", headers=hdr(w, "admin_b"))).json()["custom"] is False

        url = f"/api/v1/cases/{w.case}/checklist/lost-laptop"
        tasks = (await c.post(url, headers=analyst)).json()
        assert [t["title"] for t in tasks] == ["Was the disk encrypted?", "Was it locked remotely?"]
        assert len((await c.post(url, headers=analyst)).json()) == 2  # not added twice
        assert (await c.post(f"/api/v1/cases/{w.case}/checklist/nope", headers=analyst)).status_code == 404
        # back to the built-in lists
        assert (await c.put("/api/v1/cases/checklists", json={"text": ""}, headers=admin)).json()["custom"] is False
    run(body)
