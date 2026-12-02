"""Pull what the organization's endpoint tools know about a case asset, and keep it on the case.

Step 1 identifies the device in each connected tool (by host name, then by address); more than one match is
reported as ambiguous, never guessed. Step 2 reads a fixed, read-only set for the device's operating system,
limited to a time window around the case. Step 3 stores the result as evidence for that asset and records the
asset's OS. Every pull is in the audit log.
"""
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.device_evidence import config as dc
from app.device_evidence.http import Client, ToolError
from app.device_evidence.sources import SOURCES
from app.models.case import Case
from app.models.case_asset import CaseAsset
from app.models.device_evidence import DeviceEvidence
from app.models.tenant import Tenant
from app.utils.audit import create_audit_log

PULL_SECONDS = 45.0           # for all tools of one pull together
WINDOW_BEFORE = timedelta(hours=24)
AUTO_ASSETS = 2               # assets pulled by one AI triage run
AUTO_FRESH = timedelta(hours=24)
HOST_TYPES = ("host", "ip")


async def settings_for(db: AsyncSession, tenant_id: int) -> Dict[str, Any]:
    return dc.normalise((await db.execute(select(Tenant.device_sources).where(Tenant.id == tenant_id))).scalar())


async def live_queries_left(db: AsyncSession, tenant_id: int, cfg: dict) -> int:
    used = (await db.execute(select(func.coalesce(func.sum(DeviceEvidence.live_queries), 0)).where(
        DeviceEvidence.tenant_id == tenant_id,
        DeviceEvidence.created_at >= datetime.now(timezone.utc) - timedelta(hours=1)))).scalar() or 0
    return max(0, cfg["live_queries_per_hour"] - int(used))


def _row(case: Case, asset: CaseAsset, tool: str, status: str, user_id, trigger, **kw) -> DeviceEvidence:
    return DeviceEvidence(tenant_id=case.tenant_id, case_id=case.id, asset_id=asset.id, tool=tool, status=status,
                          created_by=user_id, trigger=trigger, sections=kw.pop("sections", []),
                          queries=kw.pop("queries", []), **kw)


async def pull(db: AsyncSession, *, case: Case, asset: CaseAsset, user_id: Optional[int], trigger: str = "manual",
               transport: Optional[Callable] = None, sleep: Optional[Callable] = None) -> List[DeviceEvidence]:
    """One evidence row per enabled tool for this asset. Flushes; the caller commits. Never raises for a tool
    that fails: that tool's row says what went wrong, in words safe to show."""
    cfg = await settings_for(db, case.tenant_id)
    tools = [t for t in dc.TOOLS if cfg[t]["enabled"]]
    hostname = asset.name if asset.asset_type != "ip" else ""
    ip = asset.ip or (asset.name if asset.asset_type == "ip" else None)
    started = time.monotonic()
    since = (case.detected_at or case.created_at or datetime.now(timezone.utc)) - WINDOW_BEFORE
    rows: List[DeviceEvidence] = []
    for tool in tools:
        if dc.never_query(cfg, hostname) or dc.never_query(cfg, asset.name):
            rows.append(_row(case, asset, tool, "skipped", user_id, trigger,
                             detail="this host is on the organization's never-query list"))
            continue
        left = PULL_SECONDS - (time.monotonic() - started)
        client = Client(db, case.tenant_id, tool, seconds=left, transport=transport, **({"sleep": sleep} if sleep else {}))
        find, evidence = SOURCES[tool]
        device = None
        try:
            if left <= 0:
                raise ToolError("deadline", f"{tool}: not checked, the earlier tools used the time for this pull")
            found = await find(client, cfg[tool], hostname, ip)
            # The never-query list is enforced on the device the tool resolved, not only on the name asked for:
            # an address or an alias must not reach a protected host. Protected matches are not listed either.
            protected = [d for d in found if dc.never_query(cfg, str(d.get("hostname") or ""))]
            if protected:
                rows.append(_row(case, asset, tool, "skipped", user_id, trigger,
                                 detail="this resolves to a host on the organization's never-query list"))
                continue
            if not found:
                rows.append(_row(case, asset, tool, "not_found", user_id, trigger,
                                 detail=f"no device named {hostname or ip} in {dc.TOOLS[tool]['name']}"))
                continue
            if len(found) > 1:
                rows.append(_row(case, asset, tool, "ambiguous", user_id, trigger,
                                 detail=f"{len(found)} devices match {hostname or ip}; none was queried",
                                 sections=[{"title": "Matching devices", "truncated": False, "rows": [
                                     {k: d.get(k) for k in ("id", "hostname", "os", "last_seen", "ip", "serial")} for d in found[:10]]}]))
                continue
            device = found[0]
            queries, note = [], None
            if tool == "fleet" and device.get("online"):
                queries = dc.queries_for(cfg, device["os"])
                allowed = await live_queries_left(db, case.tenant_id, cfg)
                if allowed < len(queries):
                    note = (f"{len(queries) - allowed} live queries not run: the organization's limit of "
                            f"{cfg['live_queries_per_hour']} per hour is reached")
                    queries = queries[:allowed]
            sections, names, live = await evidence(client, cfg[tool], device, since, queries)
            offline = device.get("online") is False
            if offline:
                note = f"offline, last seen {device.get('last_seen') or 'unknown'}; showing what the tool already holds"
            rows.append(_row(case, asset, tool, "offline" if offline else "ok", user_id, trigger, device=device,
                             sections=sections, queries=names, live_queries=live, detail=note))
        except ToolError as e:
            rows.append(_row(case, asset, tool, "error", user_id, trigger, device=device, detail=str(e)))
        if device and device.get("os") in dc.OSES:
            asset.os = device["os"]  # the next pull knows the OS before asking
    for r in rows:
        db.add(r)
        await create_audit_log(db=db, entity_type="case", entity_id=case.id, action="device_evidence_pulled",
                               tenant_id=case.tenant_id, user_id=user_id,
                               changes={"asset": asset.name, "tool": r.tool, "status": r.status, "trigger": trigger,
                                        "queries": r.queries, "live_queries": r.live_queries})
    await db.flush()
    return rows


async def pull_for_case(db: AsyncSession, case: Case, *, trigger: str = "triage", transport=None) -> int:
    """For AI triage: pull evidence for the case's host assets that have none from the last day, a few per run.
    Returns how many assets were pulled. Does nothing when no tool is enabled."""
    cfg = await settings_for(db, case.tenant_id)
    if not any(cfg[t]["enabled"] for t in dc.TOOLS):
        return 0
    fresh = select(DeviceEvidence.asset_id).where(
        DeviceEvidence.case_id == case.id, DeviceEvidence.created_at >= datetime.now(timezone.utc) - AUTO_FRESH)
    assets = (await db.execute(select(CaseAsset).where(
        CaseAsset.case_id == case.id, CaseAsset.tenant_id == case.tenant_id, CaseAsset.asset_type.in_(HOST_TYPES),
        CaseAsset.id.notin_(fresh)).order_by(CaseAsset.id).limit(AUTO_ASSETS))).scalars().all()
    for asset in assets:
        await pull(db, case=case, asset=asset, user_id=None, trigger=trigger, transport=transport)
    return len(assets)


async def latest(db: AsyncSession, tenant_id: int, case_id: int) -> List[DeviceEvidence]:
    """The newest evidence row per asset and tool of a case."""
    newest = (select(func.max(DeviceEvidence.id)).where(
        DeviceEvidence.case_id == case_id, DeviceEvidence.tenant_id == tenant_id)
        .group_by(DeviceEvidence.asset_id, DeviceEvidence.tool))
    return list((await db.execute(select(DeviceEvidence).where(DeviceEvidence.id.in_(newest))
                                  .order_by(DeviceEvidence.asset_id, DeviceEvidence.tool))).scalars())


def out(r: DeviceEvidence, asset_name: Optional[str] = None) -> dict:
    return {"id": r.id, "asset_id": r.asset_id, "asset": asset_name, "tool": r.tool,
            "tool_name": dc.TOOLS[r.tool]["name"], "status": r.status, "device": r.device, "sections": r.sections or [],
            "queries": r.queries or [], "detail": r.detail, "trigger": r.trigger, "created_at": r.created_at}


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
        items.append({"asset": r.get("asset"), "tool": r["tool_name"], "status": r["status"], "detail": r.get("detail"),
                      "device": line, "sections": [
                          {"title": s["title"], "count": len(s.get("rows") or []), "rows": (s.get("rows") or [])[:5],
                           "note": s.get("note")} for s in r.get("sections") or []]})
    return items
