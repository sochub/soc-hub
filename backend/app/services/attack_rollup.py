"""ATT&CK rollup: the tactics and techniques seen in an organization's cases in a period, next to the ones in the
security briefs that matched its observables.

"Seen in our cases" is what analysts recorded on investigation events (the category is the tactic, `technique` the
technique). It says nothing about what the organization can detect.

- A case counts for a tactic or technique when one of its events with it is dated in the period ([lo, hi), UTC).
- Median time to contain: over those cases that have a detected and a contained time.
- Briefs: items published in the period that match an observable of the organization. A brief names no technique
  itself, so its title and summary are matched against the reference pack's keywords (app/knowledge/pack.py).
"""
import statistics
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional, Set

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.knowledge import pack
from app.models.brief import BriefItem
from app.models.case import Case
from app.models.case_event import CaseEvent
from app.models.tenant import Tenant
from app.services import knowledge

TACTICS = [(key, name, tid) for key, name, tid, _ in pack.TACTICS]  # kill-chain order
_TACTIC_KEYS = [t[0] for t in TACTICS]
TECHNIQUES = {tid: (name, tactic) for tid, name, tactic, *_ in pack.TECHNIQUES}  # id -> (name, tactic key)
MAX_BRIEFS = 500
NOTE = "Seen in our cases in this period. This is not detection coverage."


def mentioned(text: str) -> List[str]:
    """The pack techniques a text mentions, best match first (keywords, at most knowledge.LIMITS of them)."""
    return [e["id"] for e in knowledge.retrieve(text) if e["kind"] == "technique"]


def suggest(text: str) -> Optional[str]:
    return next(iter(mentioned(text)), None)


async def _briefs(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime) -> Optional[Dict[str, int]]:
    """technique id -> matched briefs that mention it; None when the organization has brief matching off."""
    from app.api.v1.briefs import _matched  # the one definition of "matches our observables"
    tenant = await db.get(Tenant, tenant_id)
    if not tenant or not tenant.briefs_correlate:
        return None
    # ponytail: the newest MAX_BRIEFS matched items, scored in Python; store techniques on the item at fetch time
    # if a period ever holds more matched briefs than that.
    rows = (await db.execute(select(BriefItem.title, BriefItem.summary).where(
        BriefItem.published_at >= lo, BriefItem.published_at < hi, _matched(tenant_id))
        .order_by(BriefItem.published_at.desc()).limit(MAX_BRIEFS))).all()
    out: Dict[str, int] = defaultdict(int)
    for title, summary in rows:
        for tid in mentioned(f"{title} {summary}"):
            out[tid] += 1
    return dict(out)


def summarise(rows, briefs: Optional[Dict[str, int]]) -> dict:
    """Pure: `rows` are (case_id, category, technique, detected_at, contained_at, avoidable) of the period's events."""
    ids: Dict[str, Set[int]] = defaultdict(set)
    events: Dict[str, int] = defaultdict(int)
    cases: Dict[int, tuple] = {}
    for case_id, category, technique, detected, contained, avoidable in rows:
        tactic = category if category in _TACTIC_KEYS else TECHNIQUES.get(technique, (None, None))[1]
        cases[case_id] = (detected, contained, avoidable)
        if tactic:
            ids[f"attack:{tactic}"].add(case_id)
            events[tactic] += 1
        if technique:
            ids[f"attack:{technique}"].add(case_id)
            if tactic:
                ids[f"attack:{tactic}/{technique}"].add(case_id)

    def stats(key: str) -> dict:
        mine = [cases[i] for i in ids.get(key, ())]
        minutes = [(c - d).total_seconds() / 60 for d, c, _ in mine if d and c and d <= c]
        return {"cases": len(mine), "contain_minutes": round(statistics.median(minutes), 1) if minutes else None,
                "avoidable": any(a == "yes" for _, _, a in mine), "metric": key}

    brief_n = briefs or {}
    seen = {k.split(":", 1)[1] for k in ids if "/" not in k and k.split(":", 1)[1] not in _TACTIC_KEYS}
    techniques = [{"id": t, "name": TECHNIQUES.get(t, ("", None))[0], "tactic": TECHNIQUES.get(t, (None, None))[1],
                   "briefs": brief_n.get(t, 0), **stats(f"attack:{t}")} for t in seen | set(brief_n)]
    techniques.sort(key=lambda t: (-t["cases"], -t["briefs"], t["id"]))
    tactics = []
    for key, name, tid in TACTICS:
        cells = {k.split("/", 1)[1]: len(v) for k, v in ids.items() if k.startswith(f"attack:{key}/")}
        for t, n in brief_n.items():  # a technique only briefs mention sits under its pack tactic
            if TECHNIQUES[t][1] == key:
                cells.setdefault(t, 0)
        tactics.append({"key": key, "id": tid, "name": name, "events": events.get(key, 0),
                        "cases": len(ids.get(f"attack:{key}", ())), "metric": f"attack:{key}",
                        "briefs": sum(n for t, n in brief_n.items() if TECHNIQUES[t][1] == key),
                        "techniques": sorted(({"id": t, "name": TECHNIQUES.get(t, ("", None))[0], "cases": n,
                                               "briefs": brief_n.get(t, 0), "metric": f"attack:{key}/{t}"}
                                              for t, n in cells.items()), key=lambda c: (-c["cases"], -c["briefs"], c["id"]))})
    return {"tactics": tactics, "techniques": techniques, "briefs_matched": briefs is not None, "ids": ids}


async def rollup(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime, *, with_briefs: bool = True) -> dict:
    # ponytail: the period's events are loaded and counted in Python (an organization records hundreds or a few
    # thousand a quarter); move the counts to SQL if that grows by orders of magnitude.
    rows = (await db.execute(select(
        CaseEvent.case_id, CaseEvent.category, CaseEvent.technique, Case.detected_at, Case.contained_at, Case.avoidable)
        .join(Case, Case.id == CaseEvent.case_id)
        .where(CaseEvent.tenant_id == tenant_id, Case.tenant_id == tenant_id,
               CaseEvent.event_date >= lo, CaseEvent.event_date < hi,
               or_(CaseEvent.category.in_(_TACTIC_KEYS), CaseEvent.technique.isnot(None))))).all()
    return summarise(rows, await _briefs(db, tenant_id, lo, hi) if with_briefs else None)


async def case_ids(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime, metric: str) -> Set[int]:
    """The cases behind one cell or row (`attack:<tactic>`, `attack:<technique>`, `attack:<tactic>/<technique>`)."""
    return (await rollup(db, tenant_id, lo, hi, with_briefs=False))["ids"].get(metric) or set()
