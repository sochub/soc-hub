"""Starts the organization's device evidence workflows for a case asset, and reads back what they stored.

A device evidence workflow is any enabled manual workflow of the organization that has a "save device evidence"
step: the four templates that ship with the product (Fleet, CrowdStrike, Defender, SentinelOne) or one the
organization wrote. Connections, credentials, retries and the run history are the workflow engine's.
"""
import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.device_evidence import config as dc
from app.models.case import Case
from app.models.case_asset import CaseAsset
from app.models.device_evidence import DeviceEvidence
from app.models.tenant import Tenant
from app.models.workflow import Workflow, WorkflowRun

SAVE_STEP = "device_evidence_save"
WINDOW_BEFORE = timedelta(hours=24)
AUTO_ASSETS = 2               # assets pulled by one AI triage run
AUTO_FRESH = timedelta(hours=24)
AUTO_WAIT = 30.0              # seconds AI triage waits for the pulls it started before going on without them
HOST_TYPES = ("host", "ip")
_ACTIVE = ("queued", "running", "waiting")


async def settings_for(db: AsyncSession, tenant_id: int) -> Dict[str, Any]:
    return dc.normalise((await db.execute(select(Tenant.device_sources).where(Tenant.id == tenant_id))).scalar())


async def evidence_workflows(db: AsyncSession, tenant_id: int) -> List[Workflow]:
    rows = (await db.execute(select(Workflow).where(
        Workflow.tenant_id == tenant_id, Workflow.enabled.is_(True), Workflow.trigger_type == "manual")
        .order_by(Workflow.id))).scalars().all()
    return [w for w in rows if any(n.get("type") == SAVE_STEP for n in (w.graph or {}).get("nodes") or [])]


async def start(db: AsyncSession, *, case: Case, asset: CaseAsset, user_id: Optional[int],
                started_for: str = "manual", workflows: Optional[List[Workflow]] = None) -> List[WorkflowRun]:
    """One run per device evidence workflow, for this asset. Flushes only: the caller commits and then queues
    each run (`queue`). The asset and the time window travel in the run's trigger payload."""
    from app.workflows.runtime import create_run
    since = (case.detected_at or case.created_at or datetime.now(timezone.utc)) - WINDOW_BEFORE
    payload = {"event": "device_evidence", "case_id": case.id, "user_id": user_id, "started_for": started_for,
               "asset": {"id": asset.id, "name": asset.name, "type": asset.asset_type, "ip": asset.ip, "os": asset.os,
                         # what to look the device up by: a host asset's name, an IP asset's address
                         "hostname": asset.name if asset.asset_type != "ip" else "",
                         "address": asset.ip or (asset.name if asset.asset_type == "ip" else "")},
               "since": since.strftime("%Y-%m-%dT%H:%M:%SZ")}
    runs = []
    for wf in workflows if workflows is not None else await evidence_workflows(db, case.tenant_id):
        runs.append(await create_run(db, wf, trigger_payload=dict(payload), case_id=case.id, user_id=user_id))
    return runs


def queue(runs: List[WorkflowRun]) -> None:
    from app.tasks.workflows import advance_run_task
    for run in runs:
        advance_run_task.delay(run.id)


async def active_runs(db: AsyncSession, tenant_id: int, case_id: int) -> int:
    return (await db.execute(select(func.count()).select_from(WorkflowRun).where(
        WorkflowRun.tenant_id == tenant_id, WorkflowRun.case_id == case_id, WorkflowRun.status.in_(_ACTIVE),
        WorkflowRun.parent_run_id.is_(None),
        WorkflowRun.trigger_payload["event"].as_string() == "device_evidence"))).scalar() or 0


async def pull_for_case(db: AsyncSession, case: Case, *, wait: float = AUTO_WAIT) -> int:
    """For AI triage: start the workflows for the case's host assets that have no evidence from the last day (a
    few per run), then wait a little for them so this triage can use what they find. Returns the number of runs
    started. Commits (the runs must exist before the worker picks them up)."""
    workflows = await evidence_workflows(db, case.tenant_id)
    if not workflows:
        return 0
    fresh = select(DeviceEvidence.asset_id).where(
        DeviceEvidence.case_id == case.id, DeviceEvidence.created_at >= datetime.now(timezone.utc) - AUTO_FRESH)
    assets = (await db.execute(select(CaseAsset).where(
        CaseAsset.case_id == case.id, CaseAsset.tenant_id == case.tenant_id, CaseAsset.asset_type.in_(HOST_TYPES),
        CaseAsset.id.notin_(fresh)).order_by(CaseAsset.id).limit(AUTO_ASSETS))).scalars().all()
    runs: List[WorkflowRun] = []
    for asset in assets:
        runs += await start(db, case=case, asset=asset, user_id=None, started_for="triage", workflows=workflows)
    if not runs:
        return 0
    await db.commit()
    queue(runs)
    waited = 0.0
    while waited < wait and await active_runs(db, case.tenant_id, case.id):
        await asyncio.sleep(2)
        waited += 2
    return len(runs)


async def latest(db: AsyncSession, tenant_id: int, case_id: int) -> List[DeviceEvidence]:
    """The newest evidence row per asset and tool of a case."""
    newest = (select(func.max(DeviceEvidence.id)).where(
        DeviceEvidence.case_id == case_id, DeviceEvidence.tenant_id == tenant_id)
        .group_by(DeviceEvidence.asset_id, DeviceEvidence.tool))
    return list((await db.execute(select(DeviceEvidence).where(DeviceEvidence.id.in_(newest))
                                  .order_by(DeviceEvidence.asset_id, DeviceEvidence.tool))).scalars())


def out(r: DeviceEvidence, asset_name: Optional[str] = None) -> dict:
    return {"id": r.id, "asset_id": r.asset_id, "asset": asset_name, "tool": r.tool, "status": r.status,
            "device": r.device, "sections": r.sections or [], "queries": r.queries or [], "detail": r.detail,
            "trigger": r.trigger, "run_id": r.run_id, "created_at": r.created_at}


def summary(rows: List[dict]) -> List[dict]:
    """What the copilot is given: per pull, the device line and the first rows of each section."""
    items = []
    for r in rows:
        d = r.get("device") or {}
        line = ", ".join(filter(None, [
            f"{d.get('os')} {d.get('os_version') or ''}".strip() if d.get("os") else "",
            f"last seen {d['last_seen']}" if d.get("last_seen") else "",
            f"user {d['user']}" if d.get("user") else "",
            "agent healthy" if d.get("healthy") else ("agent not healthy" if d.get("healthy") is False else "")]))
        items.append({"asset": r.get("asset"), "tool": r["tool"], "status": r["status"], "detail": r.get("detail"),
                      "device": line, "sections": [
                          {"title": s["title"], "count": len(s.get("rows") or []), "rows": (s.get("rows") or [])[:5],
                           "note": s.get("note")} for s in r.get("sections") or []]})
    return items
