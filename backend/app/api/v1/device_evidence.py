"""Device evidence from endpoint tools: the organization's guardrails, starting a pull for a case asset, and
reading what the workflows stored."""
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.device_evidence import config as dc
from app.device_evidence import service
from app.models.case import Case
from app.models.case_asset import CaseAsset
from app.models.tenant import Tenant
from app.models.user import User
from app.utils.audit import create_audit_log

router = APIRouter()


class SettingsIn(BaseModel):
    never_query: list[str] = Field(default_factory=list, max_length=200)
    live_queries_per_hour: int = Field(dc.DEFAULT_CAP, ge=0, le=dc.MAX_CAP)
    queries: Optional[str] = Field(None, max_length=20_000)


async def _settings_out(db: AsyncSession, tenant_id: int, cfg: dict) -> dict:
    return {**cfg, "queries": cfg["queries"] or dc.BUILTIN_QUERIES, "custom_queries": bool(cfg["queries"]),
            "workflows": [{"id": w.id, "name": w.name} for w in await service.evidence_workflows(db, tenant_id)]}


@router.get("/settings")
async def read_settings(db: AsyncSession = Depends(deps.get_db), current_user: User = Depends(deps.require_admin),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    return await _settings_out(db, tenant_id, await service.settings_for(db, tenant_id))


@router.put("/settings")
async def update_settings(body: SettingsIn, db: AsyncSession = Depends(deps.get_db),
                          current_user: User = Depends(deps.require_admin),
                          tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    try:
        cfg = dc.validate(body.model_dump())
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    if cfg["queries"] and cfg["queries"].strip() == dc.BUILTIN_QUERIES.strip():
        cfg["queries"] = None  # saving the built-in text unchanged keeps following the product's set
    tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalars().one()
    before = dc.normalise(tenant.device_sources)
    tenant.device_sources = cfg
    await create_audit_log(db=db, entity_type="tenant", entity_id=tenant_id, action="device_evidence_settings_updated",
                           tenant_id=tenant_id, user_id=current_user.id,
                           changes={k: {"from": before[k], "to": cfg[k]} for k in cfg if before[k] != cfg[k]})
    await db.commit()
    return await _settings_out(db, tenant_id, cfg)


async def _case(db: AsyncSession, case_id: int, tenant_id: int) -> Case:
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))).scalars().first()
    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.get("/cases/{case_id}")
async def case_evidence(case_id: int, db: AsyncSession = Depends(deps.get_db),
                        current_user: User = Depends(deps.get_current_active_user),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """The newest pull per asset and tool, the workflows that can pull, and how many pulls are still running."""
    await _case(db, case_id, tenant_id)
    names = dict((await db.execute(select(CaseAsset.id, CaseAsset.name).where(CaseAsset.case_id == case_id))).all())
    return {"workflows": [w.name for w in await service.evidence_workflows(db, tenant_id)],
            "running": await service.active_runs(db, tenant_id, case_id),
            "evidence": [service.out(r, names.get(r.asset_id)) for r in await service.latest(db, tenant_id, case_id)]}


@router.post("/cases/{case_id}/assets/{asset_id}/pull", status_code=202)
async def pull_evidence(case_id: int, asset_id: int, db: AsyncSession = Depends(deps.get_db),
                        current_user: User = Depends(deps.require_analyst_or_above),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """Start every device evidence workflow for this asset. They run in the background like any workflow; the
    evidence appears on the asset when each finishes."""
    case = await _case(db, case_id, tenant_id)
    asset = (await db.execute(select(CaseAsset).where(
        CaseAsset.id == asset_id, CaseAsset.case_id == case_id, CaseAsset.tenant_id == tenant_id))).scalars().first()
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    if asset.asset_type not in service.HOST_TYPES:
        raise HTTPException(status_code=422, detail="Device evidence is for host and IP assets")
    runs = await service.start(db, case=case, asset=asset, user_id=current_user.id)
    if not runs:
        raise HTTPException(status_code=409, detail="No device evidence workflow is enabled: an admin installs one "
                                                    "from Workflows → Templates")
    await db.commit()
    service.queue(runs)
    return {"started": len(runs), "run_ids": [r.id for r in runs]}
