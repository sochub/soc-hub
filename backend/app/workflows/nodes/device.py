"""Workflow steps for device evidence: what any workflow that reads an endpoint tool about a case's device must
go through, whoever wrote the workflow.

    device_guard          before asking a tool about a host: the never-query list, and for live queries the
                          per-OS query set within the hourly limit
    device_evidence_save  store what came back as evidence for the asset (and check the never-query list again
                          on the device the tool resolved)

The asset is the one the run was started for (`trigger.asset`): a step cannot write evidence to another asset.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional

from sqlalchemy import func, select

from app.db.session import AsyncSessionLocal
from app.device_evidence import config as dc
from app.models.case_asset import CaseAsset
from app.models.device_evidence import STATUSES, DeviceEvidence
from app.models.tenant import Tenant
from app.utils.audit import create_audit_log
from app.workflows.nodes import NodeContext, NodeError, executor

ROWS, CELL, SECTIONS = 50, 300, 40
REFUSED = "this host is on the organization's never-query list"


async def _settings(db, tenant_id: int) -> dict:
    return dc.normalise((await db.execute(select(Tenant.device_sources).where(Tenant.id == tenant_id))).scalar())


async def _asset(nctx: NodeContext) -> CaseAsset:
    payload = nctx.run.trigger_payload if isinstance(nctx.run.trigger_payload, dict) else {}
    raw = (payload.get("asset") or {}).get("id") if isinstance(payload.get("asset"), dict) else None
    if not isinstance(raw, int) or isinstance(raw, bool):
        raise NodeError("this run was not started for an asset: start it from a case asset (Pull device evidence)")
    asset = (await nctx.db.execute(select(CaseAsset).where(
        CaseAsset.id == raw, CaseAsset.tenant_id == nctx.run.tenant_id, CaseAsset.case_id == nctx.run.case_id))).scalars().first()
    if asset is None:
        raise NodeError("the asset this run was started for is no longer on the case")
    return asset


def _names(config: dict, asset: CaseAsset) -> List[str]:
    given = config.get("hostname")
    names = given if isinstance(given, list) else [given]
    return [str(n) for n in [*names, asset.name] if n not in (None, "")]


async def _left(db, tenant_id: int, cfg: dict) -> int:
    used = (await db.execute(select(func.coalesce(func.sum(DeviceEvidence.live_queries), 0)).where(
        DeviceEvidence.tenant_id == tenant_id,
        DeviceEvidence.created_at >= datetime.now(timezone.utc) - timedelta(hours=1)))).scalar() or 0
    return max(0, cfg["live_queries_per_hour"] - int(used))


async def _record_refusal(nctx: NodeContext, asset_id: int, tool: str) -> None:
    """In its own transaction: the failed step's is rolled back, the refusal must stay."""
    run = nctx.run
    async with AsyncSessionLocal() as db:
        db.add(DeviceEvidence(tenant_id=run.tenant_id, case_id=run.case_id, asset_id=asset_id, tool=tool, status="skipped",
                              detail=REFUSED, sections=[], queries=[], run_id=run.id if run.id and run.id > 0 else None,
                              trigger=_trigger(run)))
        await create_audit_log(db=db, entity_type="case", entity_id=run.case_id, action="device_evidence_refused",
                               tenant_id=run.tenant_id, actor="automation", changes={"tool": tool, "reason": REFUSED})
        await db.commit()


def _trigger(run) -> str:
    payload = run.trigger_payload if isinstance(run.trigger_payload, dict) else {}
    return "triage" if payload.get("started_for") == "triage" else "manual"


def _same_host(candidate: Any, wanted: str) -> bool:
    """The same device name: equal, or one is the other's short name. "ws-120" is not "ws-12", and two full names
    (or two addresses) that only share the part before the first dot are different hosts."""
    a, b = str(candidate or "").lower().rstrip("."), wanted.lower().rstrip(".")
    return bool(a) and (a == b or a == b.split(".")[0] or b == a.split(".")[0])


@executor("device_guard")
async def run_device_guard(nctx: NodeContext, config: dict) -> dict:
    """Place before a tool is asked about a host, and again on what its lookup returned.

    Config: tool; hostname (the name asked for, or a list of names); and optionally
      candidates + name_key: the devices a lookup returned and the key (or dotted path) holding each one's name. The step keeps
        the ones that are the asked-for host (all of them when the asset is an address) and returns them as
        `matches`, with `count` and, when there is exactly one, `device`. More than one is ambiguous: the
        workflow reports it and queries none.
      os + live_queries: for a workflow that runs queries on the device, the organization's queries for that
        operating system, as many as the hourly limit still allows (`queries`, `not_run`).
    Refused when the asked-for name or any matching device is on the never-query list: the refusal is recorded
    and the run stops."""
    asset = await _asset(nctx)
    cfg = await _settings(nctx.db, nctx.run.tenant_id)
    tool = str(config.get("tool") or "endpoint tool")[:40]
    matches: Optional[list] = None
    names = _names(config, asset)
    if config.get("candidates") is not None:
        key = str(config.get("name_key") or "hostname")
        wanted = "" if asset.asset_type == "ip" else asset.name
        candidates = [c for c in config["candidates"] if isinstance(c, dict)] if isinstance(config["candidates"], list) else []
        matches = [c for c in candidates if not wanted or _same_host(_pick(c, key), wanted)][:25]
        names += [str(_pick(c, key)) for c in matches if _pick(c, key)]
    if any(dc.never_query(cfg, n) for n in names):
        if not getattr(nctx.run, "is_dry_run", False):
            await _record_refusal(nctx, asset.id, tool)
        raise NodeError(f"device evidence refused: {REFUSED}")
    queries, not_run = [], 0
    if config.get("live_queries") in (True, "true", "True", 1):
        wanted = dc.queries_for(cfg, dc.os_family(config.get("os")))
        allowed = await _left(nctx.db, nctx.run.tenant_id, cfg)
        # ponytail: the limit is read here and counted when evidence is saved, so two pulls started in the same
        # second can together run a few queries past it. Reserve the count here if that ever matters.
        queries, not_run = wanted[:allowed], max(0, len(wanted) - allowed)
    out = {"allowed": True, "queries": queries, "not_run": not_run, "limit": cfg["live_queries_per_hour"]}
    if matches is not None:
        out.update(matches=matches, count=len(matches), device=matches[0] if len(matches) == 1 else None)
    return out


def _cell(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v[:10])
    elif isinstance(v, dict):
        v = ", ".join(f"{k}={x}" for k, x in list(v.items())[:6])
    return str(v)[:CELL]


def _pick(row: dict, key: str) -> Any:
    """A value by dotted path (threatInfo.threatName); a list on the way maps over its items."""
    value: Any = row
    for part in key.split("."):
        if isinstance(value, list):
            value = [v.get(part) for v in value if isinstance(v, dict)]
        else:
            value = value.get(part) if isinstance(value, dict) else None
    return value


def _section(raw: Any) -> Optional[dict]:
    if not isinstance(raw, dict) or not str(raw.get("title") or "").strip():
        return None
    rows = raw.get("rows") if isinstance(raw.get("rows"), list) else []
    keys = [str(k) for k in raw.get("keys") or [] if isinstance(k, str)][:14]
    # A column is named by the last part of its path, unless two paths end the same (cmdline, parent_details.cmdline).
    last = [k.split(".")[-1] for k in keys]
    label = {k: (k.split(".")[-1] if last.count(k.split(".")[-1]) == 1 else k.replace(".", "_")) for k in keys}
    out = []
    for row in rows[:ROWS]:
        if isinstance(row, dict):
            out.append({label[k]: _cell(_pick(row, k)) for k in keys} if keys
                       else {str(k)[:40]: _cell(v) for k, v in list(row.items())[:12]})
    section = {"title": str(raw["title"])[:80], "rows": out,
               "truncated": len(rows) > ROWS or raw.get("more") in (True, "true", "True")}
    note = str(raw.get("note") or "").strip()
    if note:
        section["note"] = note[:200]
    return section


def _query_sections(spec: Any) -> List[dict]:
    """One section per query of a for_each over the guard's queries: {"results": the loop's results, "step": the
    id of the request step inside the loop, "queries": the guard's queries, "rows": path of the rows in the body}."""
    if not isinstance(spec, dict) or not isinstance(spec.get("results"), list):
        return []
    queries = spec.get("queries") if isinstance(spec.get("queries"), list) else []
    out = []
    for r in spec["results"][:SECTIONS]:
        index = r.get("index") if isinstance(r, dict) else None
        name = (queries[index] or {}).get("name") if isinstance(index, int) and index < len(queries) else None
        output = ((r.get("steps") or {}).get(str(spec.get("step"))) or {}) if isinstance(r, dict) else {}
        output = output if isinstance(output, dict) else {}
        body = output.get("body") if isinstance(output.get("body"), dict) else {}
        rows = body.get(str(spec.get("rows") or "rows"))
        note = ""
        if output.get("status") != 200:
            note = f"the query could not be run (HTTP {output.get('status')})" if output.get("status") else "the query could not be run"
        elif body.get("error"):  # osquery's own message is device text: say what it means, do not repeat it
            note = "the device could not run this query (the table may not exist on it)"
        elif body.get("status") == "offline":
            note = "the device did not answer in time"
        out.append(_section({"title": name or f"Query {index}", "rows": rows if isinstance(rows, list) else [], "note": note}))
    return [s for s in out if s]


@executor("device_evidence_save")
async def run_device_evidence_save(nctx: NodeContext, config: dict) -> dict:
    """Store one pull for the run's asset. Config: tool, status, device {id, hostname, os, os_version, last_seen,
    user, ip, healthy, online}, sections [{title, rows, keys?, note?, more?}], query_results (see
    _query_sections), queries (what was asked, as names), detail. Everything from the tool is stored as data,
    cut to size; nothing here is rendered as a template again."""
    asset = await _asset(nctx)
    run = nctx.run
    cfg = await _settings(nctx.db, run.tenant_id)
    tool = str(config.get("tool") or "").strip()[:40]
    status = str(config.get("status") or "").strip()
    if not tool or status not in STATUSES:
        raise NodeError(f"tool is required and status must be one of {', '.join(STATUSES)}")
    raw_device = config.get("device") if isinstance(config.get("device"), dict) else None
    device = None
    if raw_device:
        device = {k: _cell(raw_device.get(k)) for k in ("id", "hostname", "os_version", "last_seen", "user", "ip", "serial")}
        device["os"] = dc.os_family(raw_device.get("os"))
        for flag in ("healthy", "online"):
            device[flag] = raw_device.get(flag) if isinstance(raw_device.get(flag), bool) else None
    sections = [s for s in (_section(x) for x in (config.get("sections") or [])[:SECTIONS] if x) if s]
    sections += _query_sections(config.get("query_results"))
    live = len(config["query_results"]["results"]) if isinstance(config.get("query_results"), dict) and \
        isinstance(config["query_results"].get("results"), list) else 0
    names = [str(q)[:80] for q in config.get("queries") or [] if isinstance(q, str)][:60]
    detail = str(config.get("detail") or "").strip()[:500] or None
    # The list is enforced again on the device the tool resolved: an address or another name must not reach a
    # protected host, even in a workflow that forgot the guard.
    if device and dc.never_query(cfg, str(device.get("hostname") or "")):
        status, device, sections, names, live, detail = "skipped", None, [], [], 0, REFUSED
    if getattr(run, "is_dry_run", False):
        return {"status": status, "sections": len(sections), "stored": False}
    row = DeviceEvidence(tenant_id=run.tenant_id, case_id=run.case_id, asset_id=asset.id, tool=tool, status=status,
                         device=device, sections=sections, queries=names, live_queries=live, detail=detail,
                         run_id=run.id if run.id and run.id > 0 else None, trigger=_trigger(run))
    nctx.db.add(row)
    if device and device["os"] in dc.OSES:
        asset.os = device["os"]  # the next pull knows the operating system before asking
    await nctx.db.flush()
    await create_audit_log(db=nctx.db, entity_type="case", entity_id=run.case_id, action="device_evidence_pulled",
                           tenant_id=run.tenant_id, actor="automation",
                           changes={"asset": asset.name, "tool": tool, "status": status, "queries": names,
                                    "live_queries": live, "run_id": row.run_id})
    return {"status": status, "sections": len(sections), "stored": True, "evidence_id": row.id}
