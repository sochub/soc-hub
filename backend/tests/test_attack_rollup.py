"""ATT&CK rollup: counting, the technique field of an event, and what is suggested."""
from datetime import datetime, timedelta, timezone

import pytest

from app.schemas.case_event import CaseEventCreate, CaseEventUpdate
from app.services import attack_rollup, timeline_suggest

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def test_summarise_counts_cases_once_and_keeps_briefs_apart():
    h = lambda n: T0 + timedelta(hours=n)  # noqa: E731
    rows = [(1, "initial_access", "T1566", h(0), h(2), "yes"), (1, "initial_access", "T1566", h(0), h(2), "yes"),
            (2, "initial_access", "T1566", h(0), h(4), "no"), (3, "initial_access", None, None, None, None),
            (3, "unspecified", "T1059.001", None, None, None),      # no tactic chosen: the pack's tactic is used
            (4, "legitimate", "T9999", None, None, None)]           # unknown to the pack: listed, in no column
    r = attack_rollup.summarise(rows, {"T1566": 2, "T1486": 1})
    cols = {c["key"]: c for c in r["tactics"]}
    assert [c["key"] for c in r["tactics"]][0] == "initial_access" and len(r["tactics"]) == 12
    assert cols["initial_access"]["cases"] == 3 and cols["initial_access"]["events"] == 4
    assert cols["initial_access"]["briefs"] == 2 and cols["impact"]["briefs"] == 1 and cols["impact"]["cases"] == 0
    assert cols["impact"]["techniques"] == [{"id": "T1486", "name": attack_rollup.TECHNIQUES["T1486"][0], "cases": 0,
                                             "briefs": 1, "metric": "attack:impact/T1486"}]
    assert cols["execution"]["techniques"][0]["id"] == "T1059.001"
    top = r["techniques"][0]
    assert (top["id"], top["cases"], top["contain_minutes"], top["avoidable"], top["briefs"]) == ("T1566", 2, 180.0, True, 2)
    assert r["ids"]["attack:T1566"] == {1, 2} and r["ids"]["attack:T9999"] == {4}
    assert next(t for t in r["techniques"] if t["id"] == "T9999")["tactic"] is None
    assert attack_rollup.summarise(rows, None)["briefs_matched"] is False


def test_event_technique_is_validated_and_can_be_cleared():
    base = dict(event_date=T0, title="x")
    assert CaseEventCreate(**base, technique=" t1566.002 ").technique == "T1566.002"
    assert CaseEventCreate(**base).technique is None
    assert CaseEventUpdate(technique="").model_dump(exclude_unset=True) == {"technique": None}
    for bad in ("phishing", "T15", "T1566.2", "TA0001", "T1566; drop"):
        with pytest.raises(ValueError):
            CaseEventCreate(**base, technique=bad)


def test_suggestions_only_name_techniques_of_the_pack():
    made = timeline_suggest._candidate(T0, "Password spray against the VPN", origin="ai", technique="T0000")
    assert made["technique"] == "T1110.003"          # the model's invented id is dropped, the keywords decide
    assert timeline_suggest._candidate(T0, "x", origin="ai", technique="T1566")["technique"] == "T1566"
    assert timeline_suggest._candidate(T0, "User had lunch", origin="log")["technique"] is None
    assert attack_rollup.mentioned("") == []
