import asyncio
import logging
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.worker import celery_app
from app.ai.errors import AISlotBusy
from app.db.session import AsyncSessionLocal, engine
from app.models.case import Case, TimelineEvent
from app.models.case_artifact import CaseArtifact
from app.models.artifact import Artifact
from app.models.ioc import IOC
from app.models.playbook import PlaybookTemplate
from app.models.case_triage import CaseTriageResult
from app.device_evidence import service as device_evidence
from app.services import checklists, gather, precedents
from app.services.ai_service import AIService
from app.services.artifact_types import not_private
from app.utils.tenant_state import tenant_deactivated
from app.api.v1.copilot import _find_related_cases

logger = logging.getLogger(__name__)

# Deterministic playbook matching — never LLM-guessed, so it can only ever
# suggest a playbook the tenant actually imported. Categories mirror the
# marketplace seed set (app/scripts/seed_playbooks.py).
_CATEGORY_KEYWORDS = {
    "phishing": ["phish", "spearphish", "malicious link", "suspicious email", "credential harvest"],
    "malware": ["malware", "trojan", "virus", "backdoor", "infection", "suspicious executable"],
    "ransomware": ["ransomware", "encrypt", "ransom note", "extortion"],
    "unauthorized-access": ["unauthorized", "vpn", "brute force", "account takeover", "suspicious login"],
    "exfiltration": ["exfiltrat", "data leak", "large outbound", "unusual upload"],
    "credential-access": ["password spray", "credential stuffing", "mfa bypass", "repeated login"],
}


def best_matching_category(title: str, description: str, tags: List[str]) -> Optional[str]:
    """Pure keyword-overlap scoring, kept separate from the DB lookup so it's
    unit-testable without a database."""
    haystack = " ".join([title or "", description or "", *tags]).lower()
    best_category, best_score = None, 0
    for category, keywords in _CATEGORY_KEYWORDS.items():
        score = sum(1 for kw in keywords if kw in haystack)
        if score > best_score:
            best_category, best_score = category, score
    return best_category


async def _match_playbook(db: AsyncSession, tenant_id: int, case: Case) -> Optional[int]:
    category = best_matching_category(case.title or "", case.description or "", case.tags or [])
    if not category:
        return None
    res = await db.execute(
        select(PlaybookTemplate.id)
        .where(PlaybookTemplate.tenant_id == tenant_id, PlaybookTemplate.category == category,
               PlaybookTemplate.status == "published")
        .limit(1)
    )
    return res.scalars().first()


async def _indicator_values(db: AsyncSession, tenant_id: int, case_id: int) -> List[str]:
    a = await db.execute(
        select(Artifact.value).join(CaseArtifact, CaseArtifact.artifact_id == Artifact.id)
        .where(CaseArtifact.case_id == case_id, Artifact.tenant_id == tenant_id, not_private())
    )
    i = await db.execute(select(IOC.value).where(IOC.case_id == case_id, IOC.tenant_id == tenant_id))
    return [v for v in [*a.scalars().all(), *i.scalars().all()] if v]


# Entries the application writes about its own changes: not evidence of what happened in the incident.
_SYSTEM_EVENTS = ("status_change", "severity_change", "tags_change", "artifact_added", "artifact_removed",
                  "ticket_linked", "task")


async def _checklist_sources(db: AsyncSession, case: Case, indicator_values: List[str]) -> List[dict]:
    """What a checklist answer may rest on: the case's title and description, its notes and events (the most
    recent 30), and its indicators."""
    events = (await db.execute(select(TimelineEvent.id, TimelineEvent.content).where(
        TimelineEvent.case_id == case.id, TimelineEvent.event_type.notin_(_SYSTEM_EVENTS))
        .order_by(TimelineEvent.id.desc()).limit(30))).all()
    return ([{"kind": "description", "text": f"{case.title or ''}. {case.description or ''}"}]
            + [{"kind": "event", "id": i, "text": c or ""} for i, c in reversed(events)]
            + [{"kind": "artifact", "text": v} for v in indicator_values])


async def _run(triage_id: int) -> None:
    try:
        await _run_with_session(triage_id)
    finally:
        # The engine's pooled connections are bound to this call's event loop.
        # A Celery prefork worker reuses the process for the next task, whose
        # asyncio.run() creates a *new* loop — without disposing here, the
        # next task would reuse a now-invalid connection and fail with
        # "Task got Future attached to a different loop".
        await engine.dispose()


async def _run_with_session(triage_id: int) -> None:
    async with AsyncSessionLocal() as db:
        triage = (await db.execute(
            select(CaseTriageResult).where(CaseTriageResult.id == triage_id)
        )).scalars().first()
        if not triage:
            return
        if await tenant_deactivated(db, triage.tenant_id):  # queued before a deactivation: no LLM work
            triage.status = "failed"
            triage.error_message = "Tenant deactivated."
            await db.commit()
            return

        case = (await db.execute(select(Case).where(Case.id == triage.case_id))).scalars().first()
        if not case:
            triage.status = "failed"
            triage.error_message = "Case no longer exists."
            await db.commit()
            return

        try:
            indicator_values = await _indicator_values(db, triage.tenant_id, case.id)
            # Device evidence for the case's hosts, before the model is asked anything. Never fails the triage.
            try:
                async with db.begin_nested():  # a failure undoes only the pull, not the triage run
                    await device_evidence.pull_for_case(db, case)
            except Exception:
                logger.exception("Device evidence pull failed for case %d", case.id)
            service = AIService(tenant_id=triage.tenant_id)
            # The checklist of the incident type is answered first, from the case alone; the verdict then sees
            # which questions are still unknown.
            checklist = checklists.match(await checklists.for_tenant(db, triage.tenant_id),
                                         case.title or "", case.description or "", case.tags or [])
            if checklist:
                sources = await _checklist_sources(db, case, indicator_values)
                answers = await service.answer_checklist(
                    checklist["questions"], "\n".join(f"{s['kind']}: {s['text']}" for s in sources))
                triage.checklist = checklists.settle(checklist, answers, sources)
            generated = await service.generate_triage({
                "title": case.title,
                "description": case.description,
                "tags": case.tags or [],
                "indicator_values": indicator_values,
                "similar_closed_cases": await precedents.similar_closed_cases(db, triage.tenant_id, case.id),
                "gathered": await gather.gather(db, triage.tenant_id, case.id),
                "checklist": checklists.digest(triage.checklist) if triage.checklist else None,
            })
            if generated is None:
                triage.status = "failed"
                triage.error_message = "AI provider unavailable or returned an unusable response"
                await db.commit()
                return

            triage.proposed_severity = generated.get("severity")
            triage.proposed_tags = generated.get("tags") or []
            triage.next_steps_text = generated.get("next_steps_text")

            related = await _find_related_cases(db, triage.tenant_id, case.id, None)
            triage.related_case_ids = [r.case_id for r in related][:5]

            triage.proposed_playbook_template_id = await _match_playbook(db, triage.tenant_id, case)

            triage.status = "completed"
            await db.commit()
        except AISlotBusy:
            await db.rollback()  # nothing written yet; the row stays "pending" and the task retries
            raise
        except Exception as e:
            logger.exception("Case triage failed for case %d: %s", case.id, e)
            await db.rollback()
            triage.status = "failed"
            triage.error_message = str(e)[:500]
            await db.commit()


async def _mark_busy_failed(triage_id: int) -> None:
    try:
        async with AsyncSessionLocal() as db:
            triage = (await db.execute(
                select(CaseTriageResult).where(CaseTriageResult.id == triage_id)
            )).scalars().first()
            if triage and triage.status == "pending":
                triage.status = "failed"
                triage.error_message = "AI is busy with other background work; run triage again later."
                await db.commit()
    finally:
        await engine.dispose()


# The shared background Ollama slot (llm._shared) is taken by another worker call: instead of parking this
# pool process on the lock, retry with backoff (30 s, 60 s, ... capped at 5 min; ~1 h in total).
SLOT_RETRIES = 15


def slot_retry_countdown(retries: int) -> int:
    return min(30 * 2 ** retries, 300)


# LLM calls may take AI_TIMEOUT_SECONDS (default 120 s) each, plus provider retries.
@celery_app.task(bind=True, acks_late=True, max_retries=SLOT_RETRIES, soft_time_limit=600, time_limit=660)
def run_case_triage_task(self, triage_id: int) -> None:
    """Runs async DB/LLM work from a sync Celery task — the app's ORM layer is
    fully async, so there's no sync session to reuse here."""
    try:
        asyncio.run(_run(triage_id))
    except AISlotBusy:
        if self.request.retries >= self.max_retries:
            asyncio.run(_mark_busy_failed(triage_id))
            return
        raise self.retry(countdown=slot_retry_countdown(self.request.retries))
