"""Leadership report: outcome numbers for one organization and one period, with the period before to compare.

It answers "is the team getting better", not "how busy was it": time to contain and to recover, how much was
avoidable and why it happened, how incidents were found, false positives and SLA compliance. No number is per
analyst. Every number comes with the ids of the cases behind it (`ids`), which is what the drill-down serves.

Populations (all dates UTC, [lo, hi)):
- time to contain / recover: cases whose `contained_at` / `recovered_at` falls in the period and that have a
  `detected_at` at or before it;
- everything else: cases resolved in the period (`resolved_at`).
"""
import statistics
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Set

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import Case

# How a case was found (its `source`) counts as proactive when the team went looking, not when it was told.
PROACTIVE_SOURCES = ("threat-hunt", "brief")
TOP_ROOT_CAUSES = 5
MAX_DRILLDOWN = 200


def _in(dt: Optional[datetime], lo: datetime, hi: datetime) -> bool:
    return dt is not None and lo <= dt < hi


def _rate(part: int, whole: int) -> Optional[float]:
    return round(part / whole, 3) if whole else None


def _median_minutes(rows, begin: str, finish: str, lo: datetime, hi: datetime):
    picked = [(r.id, (getattr(r, finish) - getattr(r, begin)).total_seconds() / 60) for r in rows
              if _in(getattr(r, finish), lo, hi) and getattr(r, begin) is not None
              and getattr(r, begin) <= getattr(r, finish)]
    return (round(statistics.median(m for _, m in picked), 1) if picked else None), {i for i, _ in picked}


def summarise(rows, lo: datetime, hi: datetime) -> dict:
    """The numbers of one period and the case ids behind each (`ids`: metric key -> set of ids). Pure."""
    ids: Dict[str, Set[int]] = defaultdict(set)
    contain, ids["contained"] = _median_minutes(rows, "detected_at", "contained_at", lo, hi)
    recover, ids["recovered"] = _median_minutes(rows, "detected_at", "recovered_at", lo, hi)
    closed = [r for r in rows if _in(r.resolved_at, lo, hi)]
    ids["closed"] = {r.id for r in closed}
    causes: Counter = Counter()
    sources: Counter = Counter()
    for r in closed:
        ids[f"avoidable:{r.avoidable if r.avoidable in ('yes', 'no', 'unknown') else 'not_set'}"].add(r.id)
        cause = (r.root_cause or "").strip() or "not_set"
        ids[f"root_cause:{cause}"].add(r.id)
        if cause != "not_set":
            causes[cause] += 1
        source = (r.source or "").strip() or "not_set"
        sources[source] += 1
        ids[f"source:{source}"].add(r.id)
        if source.lower() in PROACTIVE_SOURCES:
            ids["proactive"].add(r.id)
        if r.outcome == "false_positive":
            ids["false_positive"].add(r.id)
        if r.outcome and r.outcome != "unknown":
            ids["with_outcome"].add(r.id)
        breached = r.sla_response_breach_notified_at or r.sla_resolution_breach_notified_at
        ids["sla_breached" if breached else "sla_met"].add(r.id)
    yes, no = len(ids["avoidable:yes"]), len(ids["avoidable:no"])
    return {
        "closed": len(closed),
        "time_to_contain": {"minutes": contain, "cases": len(ids["contained"])},
        "time_to_recover": {"minutes": recover, "cases": len(ids["recovered"])},
        # Of the cases where someone answered yes or no: "unknown" and unanswered say nothing either way.
        "avoidable": {"rate": _rate(yes, yes + no), "yes": yes, "no": no, "unknown": len(ids["avoidable:unknown"]),
                      "not_set": len(ids["avoidable:not_set"])},
        "root_causes": [{"name": name, "cases": n, "repeat": n > 1}
                        for name, n in sorted(causes.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_ROOT_CAUSES]],
        "root_cause_not_set": len(ids["root_cause:not_set"]),
        "found_by": [{"source": s, "cases": n, "proactive": s.lower() in PROACTIVE_SOURCES}
                     for s, n in sorted(sources.items(), key=lambda kv: (-kv[1], kv[0]))],
        "proactive": {"rate": _rate(len(ids["proactive"]), len(closed)), "cases": len(ids["proactive"])},
        # Of the cases closed with an outcome: a case nobody classified is not evidence of a true positive.
        "false_positive": {"rate": _rate(len(ids["false_positive"]), len(ids["with_outcome"])),
                           "cases": len(ids["false_positive"]), "of": len(ids["with_outcome"])},
        "sla": {"rate": _rate(len(ids["sla_met"]), len(closed)), "met": len(ids["sla_met"]),
                "breached": len(ids["sla_breached"])},
        "ids": ids,
    }


async def _rows(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime):
    """Every case with something that happened in [lo, hi).
    ponytail: loaded and counted in Python (a quarter is hundreds or a few thousand cases per organization);
    move the counts to SQL if one period ever holds hundreds of thousands."""
    def within(col):
        return (col >= lo) & (col < hi)
    return (await db.execute(select(
        Case.id, Case.source, Case.outcome, Case.root_cause, Case.avoidable, Case.resolved_at, Case.detected_at,
        Case.contained_at, Case.recovered_at, Case.sla_response_breach_notified_at,
        Case.sla_resolution_breach_notified_at,
    ).where(Case.tenant_id == tenant_id,
            or_(within(Case.resolved_at), within(Case.contained_at), within(Case.recovered_at))))).all()


def _with_previous(cur: dict, prev: dict) -> dict:
    out = {k: v for k, v in cur.items() if k != "ids"}
    out["closed"] = {"value": cur["closed"], "previous": prev["closed"]}
    for key, field in (("time_to_contain", "minutes"), ("time_to_recover", "minutes"), ("avoidable", "rate"),
                       ("proactive", "rate"), ("false_positive", "rate"), ("sla", "rate")):
        out[key] = {**cur[key], "previous": prev[key][field]}
    before = {c["name"] for c in prev["root_causes"]} | {
        k.split(":", 1)[1] for k, v in prev["ids"].items() if k.startswith("root_cause:") and v}
    out["root_causes"] = [{**c, "also_previous_period": c["name"] in before} for c in cur["root_causes"]]
    return out


async def report(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime) -> dict:
    plo = lo - (hi - lo)
    cur = summarise(await _rows(db, tenant_id, lo, hi), lo, hi)
    prev = summarise(await _rows(db, tenant_id, plo, lo), plo, lo)
    return _with_previous(cur, prev)


async def list_cases(db: AsyncSession, tenant_id: int, ids: Set[int]) -> List[dict]:
    """Cases by id for a drill-down, newest first (at most MAX_DRILLDOWN)."""
    if not ids:
        return []
    rows = (await db.execute(select(Case.id, Case.title, Case.status, Case.severity, Case.resolved_at).where(
        Case.tenant_id == tenant_id, Case.id.in_(ids)).order_by(Case.id.desc()).limit(MAX_DRILLDOWN))).all()
    return [{"id": i, "title": t, "status": getattr(s, "value", s), "severity": getattr(v, "value", v),
             "resolved_at": r.isoformat() if r else None} for i, t, s, v, r in rows]


async def cases_behind(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime, metric: str) -> List[dict]:
    """The cases behind one number of the report, newest first (at most MAX_DRILLDOWN)."""
    ids = summarise(await _rows(db, tenant_id, lo, hi), lo, hi)["ids"].get(metric) or set()
    return await list_cases(db, tenant_id, ids)


async def trend(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime, periods: int) -> List[dict]:
    """`periods` consecutive periods of the same length, the last one being [lo, hi): [{"lo", "hi", **summary}]."""
    span = hi - lo
    first = lo - span * (periods - 1)
    rows = await _rows(db, tenant_id, first, hi)
    out = []
    for i in range(periods):
        a = first + span * i
        out.append({"lo": a, "hi": a + span, **summarise(rows, a, a + span)})
    return out
