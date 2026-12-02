"""Closed cases that look like the one in front of the copilot or AI triage: "we have seen this before, and it was X".

Precedent is a case of the same organization that is closed or resolved with a real outcome. Similarity is what
the database already knows: shared indicators and assets first, then the same source, shared ATT&CK categories,
shared tags and words of the title and description.
# ponytail: Postgres full-text search computed per query, no index and no embeddings. Add a GIN index on the
# tsvector when an organization's closed cases make this slow; add embeddings only if the evaluation set shows
# indicator and word overlap miss real precedents.
"""
import re
from typing import Any, Dict, List

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.artifact import Artifact
from app.models.case import Case, CaseStatus
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.case_event import CaseEvent
from app.models.case_task import CaseTask
from app.models.containment import ContainmentAction
from app.models.ioc import IOC
from app.models.playbook import PlaybookTemplate
from app.services.artifact_types import not_private

MAX_PRECEDENTS = 3
MIN_SCORE = 3          # one shared indicator, or three shared tags / words
INDICATOR_WEIGHT = 3
_TEXT_CANDIDATES = 30  # best text matches scored after the indicator matches
_WORD = re.compile(r"[a-z0-9]{4,}")
# Words every case title has: they say nothing about which cases are alike.
_COMMON = {"case", "alert", "detected", "detection", "possible", "potential", "suspicious", "suspected", "activity",
           "from", "with", "user", "host", "reported", "multiple", "security", "incident", "source", "external",
           "internal", "event", "events", "this", "that", "been", "have", "were", "which"}


def _words(*texts: Any) -> set:
    return {w for t in texts for w in _WORD.findall(str(t or "").lower())} - _COMMON


def _duration(start, end) -> str:
    minutes = int((end - start).total_seconds() // 60)
    if minutes < 0:
        return ""
    return f"{minutes} min" if minutes < 120 else f"{minutes // 60} h" if minutes < 2880 else f"{minutes // 1440} d"


async def _indicators(db: AsyncSession, tenant_id: int, case_ids: List[int]) -> Dict[int, set]:
    """{case id: its indicator values, lowercased} from artifacts and IOCs."""
    out: Dict[int, set] = {cid: set() for cid in case_ids}
    if not case_ids:
        return out
    arts = await db.execute(
        select(CaseArtifact.case_id, Artifact.value).join(Artifact, Artifact.id == CaseArtifact.artifact_id)
        .where(CaseArtifact.case_id.in_(case_ids), Artifact.tenant_id == tenant_id, not_private()))
    iocs = await db.execute(select(IOC.case_id, IOC.value).where(IOC.case_id.in_(case_ids), IOC.tenant_id == tenant_id))
    assets = await db.execute(select(CaseAsset.case_id, CaseAsset.name, CaseAsset.ip, CaseAsset.domain)
                              .where(CaseAsset.case_id.in_(case_ids), CaseAsset.tenant_id == tenant_id))
    flat = [*arts.all(), *iocs.all(), *[(cid, v) for cid, *values in assets.all() for v in values]]
    for cid, value in flat:
        if value:
            out[cid].add(value.lower())
    return out


# Sources that say nothing about which cases are alike.
_GENERIC_SOURCES = {"", "user-reported", "other", "manual", "unknown"}


async def _categories(db: AsyncSession, tenant_id: int, case_ids: List[int]) -> Dict[int, set]:
    """{case id: the ATT&CK categories of its investigation events}."""
    out: Dict[int, set] = {cid: set() for cid in case_ids}
    rows = await db.execute(select(CaseEvent.case_id, CaseEvent.category).distinct().where(
        CaseEvent.case_id.in_(case_ids or [-1]), CaseEvent.tenant_id == tenant_id, CaseEvent.category != "unspecified"))
    for cid, category in rows.all():
        out[cid].add(category)
    return out


async def _contained_by(db: AsyncSession, tenant_id: int, case_ids: List[int]) -> Dict[int, List[str]]:
    """{case id: what contained it}: containment actions that ran, then the containment tasks that were done."""
    out: Dict[int, List[str]] = {cid: [] for cid in case_ids}
    actions = await db.execute(select(ContainmentAction.case_id, ContainmentAction.action, ContainmentAction.target).where(
        ContainmentAction.case_id.in_(case_ids or [-1]), ContainmentAction.tenant_id == tenant_id,
        ContainmentAction.status.in_(("active", "released"))).order_by(ContainmentAction.id))
    tasks = await db.execute(select(CaseTask.case_id, CaseTask.title).where(
        CaseTask.case_id.in_(case_ids or [-1]), CaseTask.tenant_id == tenant_id, CaseTask.phase == "containment",
        CaseTask.status == "done").order_by(CaseTask.order, CaseTask.id))
    for cid, action, target in actions.all():
        out[cid].append(f"{action} on {target}")
    for cid, title in tasks.all():
        out[cid].append(title)
    return {cid: steps[:4] for cid, steps in out.items()}


async def similar_closed_cases(db: AsyncSession, tenant_id: int, case_id: int, limit: int = MAX_PRECEDENTS) -> List[dict]:
    """The most similar precedents for a case, best first; [] when nothing is similar enough. Each is
    {case_id, title, outcome, closing_note, severity, shared_indicators, shared_terms, shared_categories} plus,
    when the case has them: root_cause, prevention, contained_by, time_to_contain, playbook, same_source.
    One organization only: every query is filtered by tenant_id."""
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))).scalars().first()
    if case is None:
        return []
    mine = (await _indicators(db, tenant_id, [case_id]))[case_id]
    words = _words(case.title, case.description)
    tags = {str(t).lower() for t in case.tags or []}

    precedent = (Case.tenant_id == tenant_id, Case.id != case_id,
                 Case.status.in_((CaseStatus.CLOSED, CaseStatus.RESOLVED)),
                 Case.outcome.isnot(None), Case.outcome != "unknown")
    ids: set = set()
    if mine:
        by_art = await db.execute(
            select(Case.id).join(CaseArtifact, CaseArtifact.case_id == Case.id)
            .join(Artifact, Artifact.id == CaseArtifact.artifact_id)
            .where(*precedent, func.lower(Artifact.value).in_(mine), not_private()))
        by_ioc = await db.execute(
            select(Case.id).join(IOC, IOC.case_id == Case.id).where(*precedent, func.lower(IOC.value).in_(mine)))
        by_asset = await db.execute(
            select(Case.id).join(CaseAsset, CaseAsset.case_id == Case.id).where(*precedent, or_(
                func.lower(CaseAsset.name).in_(mine), func.lower(CaseAsset.ip).in_(mine),
                func.lower(CaseAsset.domain).in_(mine))))
        ids |= set(by_art.scalars().all()) | set(by_ioc.scalars().all()) | set(by_asset.scalars().all())
    if words:
        doc = func.to_tsvector("english", func.coalesce(Case.title, "") + " " + func.coalesce(Case.description, ""))
        query = func.to_tsquery("english", " | ".join(sorted(words)[:40]))  # words are [a-z0-9] only
        by_text = await db.execute(
            select(Case.id).where(*precedent, doc.op("@@")(query))
            .order_by(func.ts_rank(doc, query).desc(), Case.id.desc()).limit(_TEXT_CANDIDATES))
        ids |= set(by_text.scalars().all())
    if not ids:
        return []

    rows = (await db.execute(
        select(Case, PlaybookTemplate.name).outerjoin(PlaybookTemplate, PlaybookTemplate.id == Case.playbook_template_id)
        .where(Case.id.in_(ids), *precedent))).all()
    row_ids = [c.id for c, _ in rows]
    theirs = await _indicators(db, tenant_id, row_ids)
    categories = await _categories(db, tenant_id, [case_id, *row_ids])
    source = (case.source or "").strip().lower()
    scored = []
    for c, playbook in rows:
        shared = sorted(mine & theirs[c.id])
        terms = sorted((words & _words(c.title, c.description)) | (tags & {str(t).lower() for t in c.tags or []}))
        same_source = source not in _GENERIC_SOURCES and (c.source or "").strip().lower() == source
        tactics = sorted(categories[case_id] & categories[c.id])
        score = INDICATOR_WEIGHT * len(shared) + len(terms) + len(tactics) + int(same_source)
        if score < MIN_SCORE:
            continue
        item = {"case_id": c.id, "title": c.title, "outcome": c.outcome, "closing_note": c.closing_note or "",
                "severity": c.severity.value if c.severity else None,
                "shared_indicators": shared[:5], "shared_terms": terms[:8], "shared_categories": tactics[:5]}
        if same_source:
            item["same_source"] = c.source
        if c.root_cause:
            item["root_cause"] = c.root_cause + (f" ({c.root_cause_detail})" if c.root_cause_detail else "")
        if c.avoidable == "yes" and c.prevention:
            item["prevention"] = c.prevention
        start = c.detected_at or c.created_at
        if c.contained_at and start and _duration(start, c.contained_at):
            item["time_to_contain"] = _duration(start, c.contained_at)
        if playbook:
            item["playbook"] = playbook
        scored.append((score, c.id, item))
    scored.sort(key=lambda s: (-s[0], -s[1]))
    best = [item for _, _, item in scored[:limit]]
    contained = await _contained_by(db, tenant_id, [p["case_id"] for p in best])
    for p in best:
        if contained[p["case_id"]]:
            p["contained_by"] = contained[p["case_id"]]
    return best


def format_precedents(items: List[dict]) -> str:
    """The digest as prompt text. Untrusted like the rest of the case: the caller puts it inside the data fence."""
    if not items:
        return "Similar closed cases of this organization: none found."
    lines = ["Similar closed cases of this organization (precedent, most similar first):"]
    for p in items:
        why = ", ".join(filter(None, [
            ("shares " + ", ".join(p["shared_indicators"])) if p.get("shared_indicators") else "",
            f"same source: {p['same_source']}" if p.get("same_source") else "",
            ("same ATT&CK categories: " + ", ".join(p["shared_categories"])) if p.get("shared_categories") else "",
            ("same terms: " + ", ".join(p["shared_terms"])) if p.get("shared_terms") else ""]))
        facts = "; ".join(filter(None, [
            f"outcome: {str(p.get('outcome') or '').replace('_', ' ')}",
            f"root cause: {str(p['root_cause'])[:150]}" if p.get("root_cause") else "",
            f"severity: {p['severity']}" if p.get("severity") else "",
            f"contained in {p['time_to_contain']}" if p.get("time_to_contain") else "",
            f"playbook: {str(p['playbook'])[:80]}" if p.get("playbook") else ""]))
        lines.append(f"  - Case #{p['case_id']}: {str(p.get('title') or '')[:200]} ({facts}) [{why}]")
        note = " ".join(str(p.get("closing_note") or "").split())[:400]
        if note:
            lines.append(f"    Closing note: {note}")
        if p.get("contained_by"):
            lines.append("    What contained it then: " + "; ".join(str(s)[:120] for s in p["contained_by"]))
        if p.get("prevention"):
            lines.append(f"    What would have prevented it: {str(p['prevention'])[:200]}")
    return "\n".join(lines)
