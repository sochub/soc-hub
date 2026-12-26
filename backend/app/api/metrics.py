"""`GET /metrics`: operator metrics in the Prometheus text format. Off until METRICS_TOKEN is set.

Every value is read from Redis/PostgreSQL at scrape time: the API and Celery run in several processes, so an
in-process counter would only ever see its own share. Totals cover the whole installation; label values come from
the fixed sets below, never from data (no organization names, alert titles or addresses).
"""
import asyncio
import hmac
import logging
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy import func, select

from app.core.config import settings
from app.db.session import AsyncSessionLocal
from app.models.case import Alert, Case, CaseStatus
from app.models.tenant import Tenant
from app.models.tenant_mailbox import TenantMailbox
from app.models.ticket_connection import TicketConnection
from app.models.workflow import WorkflowRun
from app.schemas.case import ALERT_SEVERITIES
from app.worker import AUTOMATION_QUEUE, celery_app

logger = logging.getLogger(__name__)
router = APIRouter()

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
QUEUES = (celery_app.conf.task_default_queue, AUTOMATION_QUEUE)
UNACKED_KEY = "unacked"  # kombu's hash of tasks delivered to a worker and not acknowledged, all queues together
ACTIVE_RUN_STATUSES = ("queued", "running", "waiting")
OPEN_CASE_STATUSES = tuple(s for s in CaseStatus if s not in (CaseStatus.RESOLVED, CaseStatus.CLOSED))
INTEGRATIONS = {"mailbox": TenantMailbox, "ticketing": TicketConnection}
# Whole-scrape budget; must stay below Prometheus' default scrape_timeout (10 s).
COLLECT_TIMEOUT_SECONDS = 3.0

_running: set[asyncio.Task] = set()  # the event loop keeps only weak references to tasks


def _authorize(request: Request) -> None:
    token = settings.METRICS_TOKEN
    if not token:
        raise HTTPException(status_code=404)  # same answer as a path that doesn't exist
    scheme, _, given = request.headers.get("authorization", "").partition(" ")
    # Bytes, because compare_digest rejects non-ASCII str.
    if not (hmac.compare_digest(given.strip().encode(), token.encode()) and scheme.lower() == "bearer"):
        raise HTTPException(status_code=401, detail="Invalid metrics token", headers={"WWW-Authenticate": "Bearer"})


def _family(name: str, help_text: str, samples: list[tuple[str, float]]) -> str:
    """One gauge. Label values are not escaped: they are all constants of this module."""
    lines = [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
    return "\n".join(lines + [f"{name}{labels} {value}" for labels, value in samples]) + "\n"


async def _collect_redis() -> str:
    import redis.asyncio as aioredis

    r = aioredis.from_url(settings.REDIS_URL, socket_timeout=2, socket_connect_timeout=2)
    try:
        # Celery's Redis transport keeps each queue in a list of the same name; an empty queue has no key (0).
        lengths = [await r.llen(queue) for queue in QUEUES]
        unacked = await r.hlen(UNACKED_KEY)
    finally:
        await r.aclose()
    return "".join((
        _family("sochub_queue_length", "Background tasks waiting for a worker (excludes tasks a worker holds).",
                [(f'{{queue="{q}"}}', n) for q, n in zip(QUEUES, lengths)]),
        _family("sochub_tasks_unacked", "Background tasks a worker holds and has not acknowledged (all queues).",
                [("", unacked)]),
    ))


async def _collect_postgres() -> str:
    # Nobody works on a deactivated organization's alerts and its waiting runs never expire (runtime.expire_waits):
    # counted, they would hold the numbers up for good.
    active = select(Tenant.id).where(Tenant.is_active.isnot(False))
    async with AsyncSessionLocal() as db:
        # The status filters are indexed (ix_alerts_status, ix_workflow_runs_status, ix_cases_status), so cost follows
        # the open backlog. The integration tables hold a few rows per organization.
        alerts = (await db.execute(
            select(Alert.severity, func.count(), func.min(Alert.created_at))
            .where(Alert.status == "pending", Alert.tenant_id.in_(active)).group_by(Alert.severity))).all()
        runs = dict((await db.execute(
            select(WorkflowRun.status, func.count())
            .where(WorkflowRun.status.in_(ACTIVE_RUN_STATUSES), WorkflowRun.tenant_id.in_(active))
            .group_by(WorkflowRun.status))).all())
        # Stamped by the SLA sweep, which applies each organization's targets, and never cleared.
        response, resolution = (await db.execute(
            select(func.count(Case.sla_response_breach_notified_at), func.count(Case.sla_resolution_breach_notified_at))
            .where(Case.status.in_(OPEN_CASE_STATUSES), Case.tenant_id.in_(active)))).one()
        failing = {kind: (await db.execute(
            select(func.count()).select_from(model)
            .where(model.enabled.is_(True), model.last_error.isnot(None), model.tenant_id.in_(active)))).scalar_one()
            for kind, model in INTEGRATIONS.items()}

    # The column is free text; the API only accepts ALERT_SEVERITIES. Anything else must not become a label.
    pending = dict.fromkeys((*ALERT_SEVERITIES, "other"), 0)
    for severity, count, _ in alerts:
        pending[severity if severity in ALERT_SEVERITIES else "other"] += count
    oldest = min((created for _, _, created in alerts if created), default=None)
    age = max(0.0, (datetime.now(timezone.utc) - oldest).total_seconds()) if oldest else 0.0
    return "".join((
        _family("sochub_workflow_runs", "Active workflow runs by status (queued: loop iterations not started yet).",
                [(f'{{status="{s}"}}', runs.get(s, 0)) for s in ACTIVE_RUN_STATUSES]),
        _family("sochub_alerts_pending", "Alerts waiting for triage.",
                [(f'{{severity="{s}"}}', n) for s, n in pending.items()]),
        _family("sochub_oldest_pending_alert_age_seconds", "Age of the oldest alert waiting for triage (0: none).",
                [("", round(age, 3))]),
        _family("sochub_cases_sla_breached", "Open cases that missed an SLA target.",
                [('{type="response"}', response), ('{type="resolution"}', resolution)]),
        _family("sochub_integration_errors", "Enabled integrations whose last run failed.",
                [(f'{{kind="{k}"}}', n) for k, n in failing.items()]),
    ))


def _result(source: str, task: asyncio.Task) -> Optional[str]:
    """The task's output, or None if it failed or ran out of time. Logs the error type only: messages can hold DSNs."""
    if not task.done():
        task.cancel()
        reason = "timeout"
    elif task.cancelled():
        reason = "cancelled"
    elif task.exception() is not None:
        reason = type(task.exception()).__name__
    else:
        return task.result()
    logger.warning("metrics: %s unavailable (%s)", source, reason)
    return None


def _finished(task: asyncio.Task) -> None:
    _running.discard(task)
    if not task.cancelled():
        task.exception()  # mark as retrieved, or a failure after the deadline logs a traceback


async def _collect() -> str:
    tasks = {"redis": asyncio.create_task(_collect_redis()), "postgres": asyncio.create_task(_collect_postgres())}
    for task in tasks.values():
        _running.add(task)
        task.add_done_callback(_finished)
    # asyncio.wait, not wait_for/timeout: those also wait for a cancelled task to clean up, and closing a dead
    # connection can hang just like the query did.
    await asyncio.wait(tasks.values(), timeout=COLLECT_TIMEOUT_SECONDS)
    results = {source: _result(source, task) for source, task in tasks.items()}
    # A source that is down leaves its metrics out: a 0 would read as "no backlog".
    up = _family("sochub_metrics_source_up", "1 if the source answered this scrape; 0: its metrics are missing.",
                 [(f'{{source="{s}"}}', int(text is not None)) for s, text in results.items()])
    return up + "".join(text for text in results.values() if text is not None)


@router.get("/metrics", include_in_schema=False)
async def metrics(request: Request) -> Response:
    _authorize(request)
    return Response(await _collect(), headers={"Content-Type": CONTENT_TYPE, "Cache-Control": "no-store"})
