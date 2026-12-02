"""Evidence the copilot and AI triage collect by themselves before answering, from what the product already holds:
enrichment verdicts, related cases, alerts, security briefs and asset history.

Done by code, then handed to the model, so it needs no tool calling and small local models benefit too. Read-only:
the one thing it starts is the enrichment lookup the product already runs for a new indicator, through the same
queue, kill switch, TLP rule and rate limits. Each run has a budget; what did not fit is reported as "not checked".
"""
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from sqlalchemy import String, and_, cast, func, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.enrichment import hooks
from app.enrichment.indicators import normalise
from app.models.artifact import Artifact
from app.models.brief import BriefItem
from app.models.case import Alert, Case
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.enrichment_result import EnrichmentResult
from app.models.ioc import IOC
from app.models.tenant import Tenant
from app.services.artifact_types import not_private


@dataclass
class Budget:
    indicators: int = 15     # indicator values looked at per run
    enrich: int = 5          # enrichment lookups queued per run
    seconds: float = 4.0     # wall time for the whole run
    rows: int = 5            # rows kept per kind of finding


STEPS = ("enrichment", "related cases", "alerts", "security briefs", "asset history", "device evidence")


async def _case_indicators(db: AsyncSession, tenant_id: int, case_id: int) -> List[tuple]:
    """[(raw type, value)] of the case's artifacts and IOCs, newest first, private types left out."""
    arts = await db.execute(
        select(Artifact.artifact_type, Artifact.value).join(CaseArtifact, CaseArtifact.artifact_id == Artifact.id)
        .where(CaseArtifact.case_id == case_id, Artifact.tenant_id == tenant_id, not_private())
        .order_by(CaseArtifact.id.desc()))
    iocs = await db.execute(select(IOC.ioc_type, IOC.value).where(IOC.case_id == case_id, IOC.tenant_id == tenant_id)
                            .order_by(IOC.id.desc()))
    seen, out = set(), []
    for raw_type, value in [*arts.all(), *iocs.all()]:
        raw_type = getattr(raw_type, "value", raw_type)
        if value and value.lower() not in seen:
            seen.add(value.lower())
            out.append((str(raw_type or "other"), value))
    return out


async def _enrichment(db, tenant_id, indicators, budget, queue: bool) -> dict:
    """Stored verdicts for the case's enrichable indicators; the ones never looked up are queued (up to the
    budget) and reported as queued, the rest as not checked."""
    wanted = {}
    for raw_type, value in indicators:
        norm = normalise(raw_type, value)
        if norm:
            wanted[norm] = (raw_type, value)
    if not wanted:
        return {"found": [], "note": "no indicator of a type that can be enriched"}
    rows = (await db.execute(select(EnrichmentResult).where(
        EnrichmentResult.tenant_id == tenant_id,
        EnrichmentResult.indicator_value.in_([v for _, v in wanted])))).scalars().all()
    have, found = set(), []
    for r in rows:
        if (r.indicator_type, r.indicator_value) not in wanted:
            continue
        have.add((r.indicator_type, r.indicator_value))
        if r.status == "ok" and r.verdict:
            found.append({"value": r.indicator_value, "source": r.source, "verdict": r.verdict, "score": r.score})
        elif r.status == "not_found":
            found.append({"value": r.indicator_value, "source": r.source, "verdict": "no record", "score": None})
    missing = [k for k in wanted if k not in have]
    queued = 0
    if queue and settings.ENRICHMENT_ENABLED:
        for key in missing[:budget.enrich]:
            raw_type, value = wanted[key]
            hooks.enqueue(tenant_id, raw_type, value, None)  # None = the organization's artifact TLP rule applies
            queued += 1
    note = "; ".join(filter(None, [
        f"{queued} lookup(s) queued" if queued else "",
        f"{len(missing) - queued} indicator(s) not checked" if len(missing) - queued else ""]))
    return {"found": found[:budget.rows * 3], "note": note}


async def _related(db, tenant_id, case_id, values, budget) -> dict:
    lowered = [v.lower() for v in values]
    art = await db.execute(
        select(Case.id, Case.title, Case.status, Artifact.value).join(CaseArtifact, CaseArtifact.case_id == Case.id)
        .join(Artifact, Artifact.id == CaseArtifact.artifact_id)
        .where(Case.tenant_id == tenant_id, Case.id != case_id, func.lower(Artifact.value).in_(lowered), not_private()))
    ioc = await db.execute(
        select(Case.id, Case.title, Case.status, IOC.value).join(IOC, IOC.case_id == Case.id)
        .where(Case.tenant_id == tenant_id, Case.id != case_id, func.lower(IOC.value).in_(lowered)))
    by_case: Dict[int, dict] = {}
    for cid, title, status, value in [*art.all(), *ioc.all()]:
        entry = by_case.setdefault(cid, {"case_id": cid, "title": title, "status": getattr(status, "value", status),
                                         "shares": set()})
        entry["shares"].add(value)
    found = sorted(by_case.values(), key=lambda e: (-len(e["shares"]), -e["case_id"]))[:budget.rows]
    return {"found": [{**e, "shares": sorted(e["shares"])[:5]} for e in found]}


async def _alerts(db, tenant_id, case_id, values, budget) -> dict:
    """Alerts of the organization, not on this case, whose payload or title mentions one of the indicators."""
    # ponytail: a text search over the alert payload per value, newest alerts first. Add an index or an indicator
    # table for alerts if an organization keeps enough alerts to make this slow.
    checked = values[:5]
    text = func.lower(func.coalesce(Alert.title, "") + " " + cast(Alert.payload, String))
    rows = (await db.execute(
        select(Alert.id, Alert.title, Alert.status, Alert.source).where(
            Alert.tenant_id == tenant_id, or_(Alert.case_id.is_(None), Alert.case_id != case_id),
            or_(*[text.contains(v.lower(), autoescape=True) for v in checked]))
        .order_by(Alert.id.desc()).limit(budget.rows))).all()
    note = f"{len(values) - len(checked)} indicator(s) not checked" if len(values) > len(checked) else ""
    return {"found": [{"alert_id": i, "title": t, "status": s, "source": src} for i, t, s, src in rows], "note": note}


async def _briefs(db, tenant_id, values, budget) -> dict:
    tenant = (await db.execute(select(Tenant.briefs_enabled, Tenant.briefs_correlate).where(Tenant.id == tenant_id))).first()
    if not tenant or not tenant.briefs_enabled or not tenant.briefs_correlate:
        return {"found": [], "note": "security briefs matching is off for this organization"}
    lowered = [v.lower() for v in values]
    ind = func.jsonb_array_elements(func.coalesce(cast(BriefItem.indicators, JSONB), cast("[]", JSONB))).table_valued("value")
    cve = func.jsonb_array_elements_text(cast(BriefItem.cves, JSONB)).table_valued("value")
    rows = (await db.execute(
        select(BriefItem.id, BriefItem.title, BriefItem.published_at).where(or_(
            select(1).select_from(ind).where(func.lower(ind.c.value.op("->>")("value")).in_(lowered)).exists(),
            select(1).select_from(cve).where(func.lower(cve.c.value).in_(lowered)).exists()))
        .order_by(BriefItem.published_at.desc()).limit(budget.rows))).all()
    return {"found": [{"brief_id": i, "title": t, "published": p.date().isoformat() if p else None} for i, t, p in rows]}


async def _asset_history(db, tenant_id, case_id, budget) -> dict:
    """Other cases that name the same asset (host, account) as this one."""
    mine = (await db.execute(select(func.lower(CaseAsset.name)).where(
        CaseAsset.case_id == case_id, CaseAsset.tenant_id == tenant_id))).scalars().all()
    if not mine:
        return {"found": [], "note": "the case has no assets"}
    rows = (await db.execute(
        select(CaseAsset.name, Case.id, Case.title, Case.status, Case.outcome)
        .join(Case, and_(Case.id == CaseAsset.case_id, Case.tenant_id == tenant_id))
        .where(CaseAsset.tenant_id == tenant_id, CaseAsset.case_id != case_id, func.lower(CaseAsset.name).in_(mine))
        .order_by(Case.id.desc()).limit(budget.rows))).all()
    return {"found": [{"asset": n, "case_id": cid, "title": t, "status": getattr(s, "value", s), "outcome": o}
                      for n, cid, t, s, o in rows]}


async def _device_evidence(db, tenant_id, case_id) -> dict:
    """What the endpoint tools said about the case's assets, as already pulled and stored (nothing is asked of a
    tool here; pulls happen in AI triage and when an analyst asks for one)."""
    from app.device_evidence import service
    names = dict((await db.execute(select(CaseAsset.id, CaseAsset.name).where(
        CaseAsset.case_id == case_id, CaseAsset.tenant_id == tenant_id))).all())
    rows = [service.out(r, names.get(r.asset_id)) for r in await service.latest(db, tenant_id, case_id)]
    return {"found": service.summary(rows), "note": "" if rows else "none pulled for this case"}


async def gather(db: AsyncSession, tenant_id: int, case_id: int, *, budget: Optional[Budget] = None,
                 queue_enrichment: bool = True) -> Dict[str, Any]:
    """{step: {"found": [...], "note": str}} for the steps that ran, plus "not_checked": the steps and indicators
    the budget left out. One organization only: every query is filtered by tenant_id."""
    budget = budget or Budget()
    started = time.monotonic()
    indicators = await _case_indicators(db, tenant_id, case_id)
    used = indicators[:budget.indicators]
    values = [v for _, v in used]
    out: Dict[str, Any] = {"not_checked": []}
    if len(indicators) > len(used):
        out["not_checked"].append(f"{len(indicators) - len(used)} older indicator(s)")
    steps = {
        "enrichment": lambda: _enrichment(db, tenant_id, used, budget, queue_enrichment),
        "related cases": lambda: _related(db, tenant_id, case_id, values, budget),
        "alerts": lambda: _alerts(db, tenant_id, case_id, values, budget),
        "security briefs": lambda: _briefs(db, tenant_id, values, budget),
        "asset history": lambda: _asset_history(db, tenant_id, case_id, budget),
        "device evidence": lambda: _device_evidence(db, tenant_id, case_id),
    }
    for name in STEPS:
        if time.monotonic() - started > budget.seconds:
            out["not_checked"].append(name)
            continue
        if not values and name not in ("asset history", "device evidence"):
            out[name] = {"found": [], "note": "the case has no indicators"}
            continue
        out[name] = await steps[name]()
    return out


def _line(name: str, item: dict) -> str:
    if name == "enrichment":
        score = f", score {item['score']}" if item.get("score") else ""
        return f"{item['value']}: {item['verdict']} per {item['source']}{score}"
    if name == "related cases":
        return f"case #{item['case_id']} ({item['status']}) \"{str(item['title'])[:120]}\" shares {', '.join(item['shares'])}"
    if name == "alerts":
        return f"alert #{item['alert_id']} ({item['status']}, {item['source']}) \"{str(item['title'])[:120]}\""
    if name == "security briefs":
        return f"brief \"{str(item['title'])[:150]}\" ({item['published']})"
    if name == "device evidence":
        head = f"{item['asset']} in {item['tool']}: {item['status']}" + (f" ({item['device']})" if item.get("device") else "") \
            + (f"; {item['detail']}" if item.get("detail") else "")
        parts = [head]
        for s in item.get("sections") or []:
            rows = "; ".join(", ".join(f"{k}={str(v)[:80]}" for k, v in r.items() if v not in (None, "", [])) for r in s["rows"][:3])
            parts.append(f"      {s['title']} ({s['count']}): {rows or s.get('note') or 'none'}"[:600])
        return "\n".join(parts)
    outcome = f", outcome {str(item['outcome']).replace('_', ' ')}" if item.get("outcome") else ""
    return f"{item['asset']} also in case #{item['case_id']} ({item['status']}{outcome}) \"{str(item['title'])[:120]}\""


def format_gathered(g: Optional[Dict[str, Any]]) -> str:
    """The findings as prompt text; "" when nothing was gathered. Untrusted (titles, payload-derived text): the
    caller puts it inside the data fence."""
    if not g:
        return ""
    lines = ["Gathered automatically before answering (other cases, alerts, briefs and stored enrichment):"]
    for name in STEPS:
        step = g.get(name)
        if step is None:
            continue
        note = f" ({step['note']})" if step.get("note") else ""
        if not step["found"]:
            lines.append(f"  {name}: nothing found{note}")
            continue
        lines.append(f"  {name}{note}:")
        lines += [f"    - {_line(name, item)}" for item in step["found"]]
    if g.get("not_checked"):
        lines.append("  not checked (budget): " + ", ".join(g["not_checked"]))
    return "\n".join(lines)


def looked_at(g: Optional[Dict[str, Any]]) -> str:
    """One line for the analyst: what was looked at and how much each step found."""
    if not g:
        return ""
    parts = []
    for name in STEPS:
        step = g.get(name)
        if step is not None:
            note = f"; {step['note']}" if step.get("note") else ""
            parts.append(f"{name} ({len(step['found'])} found{note})")
    left = f" Not checked: {', '.join(g['not_checked'])}." if g.get("not_checked") else ""
    return "**What I looked at**: " + " · ".join(parts) + "." + left
