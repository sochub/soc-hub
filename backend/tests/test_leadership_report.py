"""Leadership figures (GET /stats/leadership-report and its drill-down); the Reports section builds on them."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.models.case import CaseStatus
from app.services.leadership_report import summarise
from tests.test_team_insights import _ago, _scenario, _week

URL = "/api/v1/stats/leadership-report"
LO, HI = datetime(2026, 11, 1, tzinfo=timezone.utc), datetime(2026, 12, 1, tzinfo=timezone.utc)


def _row(i, **kw):
    base = dict(id=i, source="siem", outcome=None, root_cause=None, avoidable=None, resolved_at=None, detected_at=None,
                contained_at=None, recovered_at=None, sla_response_breach_notified_at=None,
                sla_resolution_breach_notified_at=None)
    return SimpleNamespace(**{**base, **kw})


def test_summarise_counts_what_it_says():
    d = datetime(2026, 11, 10, 8, tzinfo=timezone.utc)
    rows = [
        _row(1, resolved_at=d, detected_at=d, contained_at=d + timedelta(minutes=30), recovered_at=d + timedelta(hours=4),
             root_cause="phishing", avoidable="yes", outcome="true_positive_with_impact", source="threat-hunt"),
        _row(2, resolved_at=d, detected_at=d, contained_at=d + timedelta(minutes=90), root_cause="phishing",
             avoidable="no", outcome="false_positive", sla_resolution_breach_notified_at=d),
        _row(3, resolved_at=d, avoidable="unknown", outcome="unknown", source="Brief"),
        _row(4, resolved_at=d, root_cause="insider"),
        # contained in the period but closed after it: counts for the time, not for the closure numbers
        _row(5, resolved_at=HI + timedelta(days=2), detected_at=d, contained_at=d + timedelta(minutes=60)),
        # milestone before detection (bad data) and a case from another period: ignored
        _row(6, detected_at=d, contained_at=d - timedelta(minutes=5)),
        _row(7, resolved_at=LO - timedelta(days=1), root_cause="phishing"),
    ]
    s = summarise(rows, LO, HI)
    assert s["closed"] == 4
    assert s["time_to_contain"] == {"minutes": 60.0, "cases": 3} and s["ids"]["contained"] == {1, 2, 5}
    assert s["time_to_recover"] == {"minutes": 240.0, "cases": 1}
    assert s["avoidable"] == {"rate": 0.5, "yes": 1, "no": 1, "unknown": 1, "not_set": 1}
    assert s["root_causes"] == [{"name": "phishing", "cases": 2, "repeat": True},
                                {"name": "insider", "cases": 1, "repeat": False}]
    assert s["root_cause_not_set"] == 1
    assert s["proactive"] == {"rate": 0.5, "cases": 2} and s["ids"]["proactive"] == {1, 3}
    assert s["false_positive"] == {"rate": 0.5, "cases": 1, "of": 2}   # "unknown" and unset outcomes are left out
    assert s["sla"] == {"rate": 0.75, "met": 3, "breached": 1}
    empty = summarise([], LO, HI)
    assert empty["closed"] == 0 and empty["avoidable"]["rate"] is None and empty["time_to_contain"]["minutes"] is None


def test_report_drilldown_pdf_and_access(monkeypatch):
    async def body(c, state, ctx):
        when = _ago(days=2)
        closed = dict(status=CaseStatus.CLOSED, created_at=when - timedelta(hours=5), resolved_at=when)
        a = await ctx.case(**closed, title="hunted", source="threat-hunt", root_cause="phishing", avoidable="yes",
                           outcome="true_positive_with_impact", detected_at=when - timedelta(hours=3),
                           contained_at=when - timedelta(hours=2))
        b = await ctx.case(**closed, title="reported <b>", source="user-reported", root_cause="phishing",
                           avoidable="no", outcome="false_positive")
        await ctx.case(tenant=ctx.T2, **closed, title="other org", root_cause="phishing")
        old = dict(closed, resolved_at=_ago(days=9))   # the period before
        await ctx.case(**old, title="earlier", root_cause="phishing", avoidable="yes", outcome="false_positive")

        r = await c.get(URL, params=_week())
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["closed"] == {"value": 2, "previous": 1} and "ids" not in d
        assert d["time_to_contain"]["minutes"] == 60.0 and d["time_to_contain"]["previous"] is None
        assert d["avoidable"]["rate"] == 0.5 and d["avoidable"]["previous"] == 1.0
        assert d["root_causes"] == [{"name": "phishing", "cases": 2, "repeat": True, "also_previous_period": True}]
        assert d["proactive"]["rate"] == 0.5 and d["false_positive"]["rate"] == 0.5 and d["sla"]["rate"] == 1.0
        assert {s["source"]: s["proactive"] for s in d["found_by"]} == {"threat-hunt": True, "user-reported": False}

        r = await c.get(f"{URL}/cases", params={**_week(), "metric": "root_cause:phishing"})
        assert r.status_code == 200 and [x["id"] for x in r.json()["cases"]] == sorted([a, b], reverse=True), r.text
        r = await c.get(f"{URL}/cases", params={**_week(), "metric": "proactive"})
        assert [x["id"] for x in r.json()["cases"]] == [a]
        assert (await c.get(f"{URL}/cases", params={**_week(), "metric": "owner:3"})).status_code == 422

        assert (await c.get(URL)).status_code == 200                  # default: the previous calendar month
        state["role"] = "analyst"                                     # admins only, every route
        for path in ("", "/cases?metric=closed"):
            assert (await c.get(URL + path)).status_code == 403, path
    asyncio.run(_scenario(monkeypatch, body))
