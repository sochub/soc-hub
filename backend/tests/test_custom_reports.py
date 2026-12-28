"""Reports section: the widget catalog, saved reports, widget data and the PDF."""
import asyncio
from datetime import timedelta

from sqlalchemy import delete

from app.db.session import AsyncSessionLocal
from app.models.case import Alert, CaseStatus
from app.models.case_event import CaseEvent
from app.models.custom_report import CustomReport
from app.services import report_widgets
from types import SimpleNamespace

from app.api import deps
from app.main import app
from tests.test_team_insights import _ago, _deny, _scenario, _week

URL = "/api/v1/reports"


def test_clean_keeps_only_known_types_and_options():
    out = report_widgets.clean([{"id": "a", "type": "custom_chart", "width": "full", "title": "T" * 500,
                                 "config": {"group_by": "source", "evil": "drop table", "style": "pie"}},
                                {"id": "b", "type": "text", "config": {"text": "x" * 9000}}])
    assert out[0]["config"] == {"dataset": "cases", "group_by": "source", "style": "pie", "basis": "created",
                                "severity": "", "status": "", "source": ""}
    assert len(out[0]["title"]) == 120 and out[1]["width"] == "half" and len(out[1]["config"]["text"]) == 5000
    for bad in ([{"id": "a", "type": "nope"}], [{"id": "a", "type": "text"}, {"id": "a", "type": "text"}],
                [{"type": "text"}], "x", [{"id": str(i), "type": "divider"} for i in range(41)]):
        try:
            report_widgets.clean(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")
    assert all(w["fn"] is None or callable(w["fn"]) for w in report_widgets.CATALOG.values())
    assert [w["type"] for w in report_widgets.from_template("leadership")["widgets"]][:2] == ["heading", "time_to_contain"]


def test_reports_end_to_end(monkeypatch):
    async def body(c, state, ctx):
        # writes record who made them: the shared harness's admin override returns no user
        app.dependency_overrides[deps.require_admin] = lambda: (
            SimpleNamespace(id=ctx.U["admin"]) if state["role"] == "admin" else _deny())
        when = _ago(days=2)
        closed = dict(status=CaseStatus.CLOSED, created_at=when - timedelta(hours=5), resolved_at=when)
        a = await ctx.case(**closed, title="hunted", source="threat-hunt", root_cause="phishing", avoidable="yes",
                           severity="high", outcome="true_positive_with_impact",
                           detected_at=when - timedelta(hours=3), contained_at=when - timedelta(hours=2))
        await ctx.case(**closed, title="reported", source="user-reported", root_cause="phishing", severity="low",
                       outcome="false_positive")
        await ctx.case(tenant=ctx.T2, **closed, title="other org", severity="critical", root_cause="phishing")
        await ctx.add(Alert(tenant_id=ctx.T, source="edr", title="beacon", severity="high", payload={}, status="pending"),
                      Alert(tenant_id=ctx.T2, source="edr", title="foreign", severity="high", payload={}))
        other = await ctx.case(tenant=ctx.T2, title="other org 2")
        ev = dict(event_date=when - timedelta(hours=3), title="e")
        await ctx.add(CaseEvent(case_id=a, tenant_id=ctx.T, category="initial_access", technique="T1566.002", **ev),
                      CaseEvent(case_id=a, tenant_id=ctx.T, category="initial_access", **ev),
                      CaseEvent(case_id=a, tenant_id=ctx.T, category="legitimate", **ev),
                      CaseEvent(case_id=a, tenant_id=ctx.T, category="impact", title="old",
                                event_date=when - timedelta(days=60)),
                      CaseEvent(case_id=other, tenant_id=ctx.T2, category="execution", technique="T1059", **ev))
        try:
            cat = (await c.get(f"{URL}/widgets")).json()
            types = {w["type"] for w in cat["widgets"]}
            assert {"trend", "custom_chart", "custom_table", "time_to_contain", "text"} <= types
            assert cat["templates"][0]["key"] == "leadership" and "fn" not in cat["widgets"][0]

            # every widget of the catalog answers for a real period, and none of them fails
            every = [{"id": t, "type": t} for t in sorted(types)]
            r = await c.post(f"{URL}/data", json={"widgets": every, **_week()})
            assert r.status_code == 200, r.text
            d = r.json()["data"]
            assert not [k for k, v in d.items() if v["kind"] == "error"], d
            assert d["time_to_contain"]["value"] == 60.0 and d["time_to_contain"]["metric"] == "contained"
            assert d["cases_closed"]["value"] == 2 and d["alerts_received"]["value"] == 1   # the other org is not counted
            assert d["root_causes"]["rows"] == [["phishing", 2, "repeat"]]
            assert d["trend"]["series"][0]["values"][-1] == 2 and len(d["trend"]["labels"]) == 6
            assert {r_["label"]: r_["value"] for r_ in d["cases_by_severity"]["rows"]} == {"high": 1, "low": 1}

            # ATT&CK: what the events of the period carry; another organization and another period are not counted
            cols = {col["key"]: col for col in d["attack_matrix"]["columns"]}
            assert len(cols) == 12 and cols["initial_access"]["cases"] == 1 and cols["initial_access"]["events"] == 2
            assert [(t["id"], t["cases"]) for t in cols["initial_access"]["techniques"]] == [("T1566.002", 1)]
            assert cols["execution"]["cases"] == 0 and cols["impact"]["cases"] == 0
            assert "not detection coverage" in d["attack_matrix"]["note"]
            assert d["attack_techniques"]["rows"] == [["T1566.002 Spearphishing Link", "Initial Access", 1, "1h 0m", "yes", 0]]
            for metric in ("attack:initial_access", "attack:T1566.002", "attack:initial_access/T1566.002"):
                r = await c.get(f"{URL}/cases", params={**_week(), "metric": metric})
                assert r.status_code == 200 and [x["id"] for x in r.json()["cases"]] == [a], metric
            assert (await c.get(f"{URL}/cases", params={**_week(), "metric": "attack:execution"})).json()["cases"] == []

            custom = [{"id": "c", "type": "custom_chart", "config": {"group_by": "source", "basis": "closed"}},
                      {"id": "t", "type": "custom_table", "config": {"columns": ["id", "title", "tenant_id"], "severity": "high"}},
                      {"id": "x", "type": "custom_chart", "config": {"dataset": "alerts", "group_by": "day"}},
                      {"id": "n", "type": "custom_table", "config": {"severity": "'; drop table cases; --"}}]
            d = (await c.post(f"{URL}/data", json={"widgets": custom, **_week()})).json()["data"]
            assert {r_["label"]: r_["value"] for r_ in d["c"]["rows"]} == {"threat-hunt": 1, "user-reported": 1}
            assert d["t"]["columns"] == ["Id", "Title"] and d["t"]["rows"] == [[a, "hunted"]] and d["t"]["case_ids"] == [a]
            assert d["x"]["kind"] == "series" and sum(d["x"]["series"][0]["values"]) == 1
            assert d["n"]["rows"] == []                                   # an unknown filter value matches nothing

            r = await c.post(URL + "/", json={"name": "Monthly", "template": "leadership"})
            assert r.status_code == 201, r.text
            rid, widgets = r.json()["id"], r.json()["widgets"]
            assert len(widgets) == len(report_widgets.LEADERSHIP_TEMPLATE)
            r = await c.put(f"{URL}/{rid}", json={"name": "Monthly v2", "period": "last_quarter", "widgets": widgets[:3] + [
                {"id": "note", "type": "text", "width": "full", "config": {"text": "<script>alert(1)</script> board notes"}}]})
            assert r.status_code == 200 and r.json()["name"] == "Monthly v2" and len(r.json()["widgets"]) == 4
            assert (await c.put(f"{URL}/{rid}", json={"name": "x", "widgets": [{"id": "a", "type": "nope"}]})).status_code == 422
            assert [x["name"] for x in (await c.get(URL + "/")).json()] == ["Monthly v2"]
            # the PDF draws every kind of widget, including ones without a note and one that fails
            full = [{"id": t, "type": t} for t in sorted(types)] + [{"id": "bad", "type": "custom_chart", "config": {"group_by": "nope"}}]
            assert (await c.put(f"{URL}/{rid}", json={"name": "Monthly v2", "widgets": full[:40]})).status_code == 200
            r = await c.get(f"{URL}/{rid}/pdf", params=_week())
            assert r.status_code == 200 and r.content[:5] == b"%PDF-" and "monthly-v2-" in r.headers["content-disposition"]
            r = await c.get(f"{URL}/cases", params={**_week(), "metric": "root_cause:phishing"})
            assert r.status_code == 200 and len(r.json()["cases"]) == 2

            state["tenant"] = ctx.T2                                      # another organization never sees it
            assert (await c.get(f"{URL}/{rid}")).status_code == 404 and (await c.get(URL + "/")).json() == []
            assert (await c.delete(f"{URL}/{rid}")).status_code == 404
            state["tenant"] = ctx.T
            state["role"] = "analyst"                                     # everyone reads, only admins write
            assert (await c.get(f"{URL}/{rid}")).status_code == 200
            assert (await c.post(f"{URL}/data", json={"widgets": widgets[:2]})).status_code == 200
            assert (await c.post(URL + "/", json={"name": "n"})).status_code == 403
            assert (await c.put(f"{URL}/{rid}", json={"name": "n"})).status_code == 403
            assert (await c.delete(f"{URL}/{rid}")).status_code == 403
            state["role"] = "admin"
            assert (await c.delete(f"{URL}/{rid}")).status_code == 204 and (await c.get(f"{URL}/{rid}")).status_code == 404
        finally:
            async with AsyncSessionLocal() as db:
                await db.execute(delete(CustomReport).where(CustomReport.tenant_id.in_([ctx.T, ctx.T2])))
                await db.execute(delete(Alert).where(Alert.tenant_id.in_([ctx.T, ctx.T2])))
                await db.commit()
    asyncio.run(_scenario(monkeypatch, body))
