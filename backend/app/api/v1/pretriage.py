"""Alert pre-triage settings (admins), what it did lately, and the indicators it ignores. The work itself is
app.services.pretriage."""
from datetime import datetime, timezone
from typing import Any, List, Literal, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.models.tenant import Tenant
from app.models.user import User
from app.schemas.ignored_indicator import IgnoredIndicatorCreate, IgnoredIndicatorOut, IgnoredIndicatorUpdate
from app.services import ignored_indicators, pretriage
from app.utils.audit import create_audit_log

router = APIRouter()


class SettingsIn(BaseModel):
    mode: Literal["off", "score", "act"]
    promote_at: Optional[int] = Field(None, ge=50, le=100, description="Promote at this confidence; null = never.")
    dismiss_at: Optional[int] = Field(None, ge=80, le=100, description="Dismiss at this confidence; null = never.")


async def _out(db: AsyncSession, tenant_id: int, cfg: dict) -> dict:
    return {**{k: cfg[k] for k in ("mode", "promote_at", "dismiss_at", "enabled_at")},
            "stats": await pretriage.stats(db, tenant_id),
            "guardrails": {"min_dismissed": pretriage.MIN_DISMISSED, "min_dismiss_days": pretriage.MIN_DISMISS_DAYS,
                           "history_days": pretriage.HISTORY_DAYS, "model_alone_cap": pretriage.MODEL_ALONE_CAP}}


async def _load(db: AsyncSession, tenant_id: int) -> dict:
    return pretriage.normalise((await db.execute(
        select(Tenant.alert_pretriage).where(Tenant.id == tenant_id))).scalar())


@router.get("/settings")
async def read_settings(db: AsyncSession = Depends(deps.get_db), current_user: User = Depends(deps.require_admin),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    return await _out(db, tenant_id, await _load(db, tenant_id))


@router.put("/settings")
async def update_settings(body: SettingsIn, db: AsyncSession = Depends(deps.get_db),
                          current_user: User = Depends(deps.require_admin),
                          tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """Turn alert pre-triage on or off and set when it may act. Only alerts received after it was turned on are
    scored; turning it off and on again starts from that moment."""
    old = await _load(db, tenant_id)
    cfg = pretriage.normalise(body.model_dump())
    if cfg["mode"] != "off":
        cfg["enabled_at"] = old["enabled_at"] if old["mode"] != "off" and old["enabled_at"] else \
            datetime.now(timezone.utc).isoformat()
    tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalars().one()
    tenant.alert_pretriage = cfg
    await create_audit_log(db=db, entity_type="tenant", entity_id=tenant_id, action="alert_pretriage_settings_updated",
                           tenant_id=tenant_id, user_id=current_user.id,
                           changes={k: {"old": old[k], "new": cfg[k]} for k in ("mode", "promote_at", "dismiss_at")
                                    if old[k] != cfg[k]})
    await db.commit()
    return await _out(db, tenant_id, cfg)


@router.get("/ignored-indicators", response_model=List[IgnoredIndicatorOut])
async def list_ignored_indicators(db: AsyncSession = Depends(deps.get_db),
                                  current_user: User = Depends(deps.get_current_active_user),
                                  tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """Shared addresses and domains pre-triage does not count, the next to expire first. Expired entries are listed
    but have no effect."""
    return await ignored_indicators.list_entries(db, tenant_id=tenant_id)


@router.post("/ignored-indicators", response_model=IgnoredIndicatorOut, status_code=201)
async def create_ignored_indicator(body: IgnoredIndicatorCreate, db: AsyncSession = Depends(deps.get_db),
                                   current_user: User = Depends(deps.require_admin),
                                   tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    row = await ignored_indicators.create_entry(db, tenant_id=tenant_id, user_id=current_user.id, **body.model_dump())
    await db.commit()
    await db.refresh(row)
    return row


@router.put("/ignored-indicators/{entry_id}", response_model=IgnoredIndicatorOut)
async def update_ignored_indicator(entry_id: int, body: IgnoredIndicatorUpdate, db: AsyncSession = Depends(deps.get_db),
                                   current_user: User = Depends(deps.require_admin),
                                   tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """Change the note, or renew the entry for `days` from now."""
    row = await ignored_indicators.get_entry(db, entry_id, tenant_id=tenant_id)
    await ignored_indicators.update_entry(db, row=row, user_id=current_user.id,
                                          data=body.model_dump(exclude_unset=True))
    await db.commit()
    await db.refresh(row)
    return row


@router.delete("/ignored-indicators/{entry_id}", status_code=204)
async def delete_ignored_indicator(entry_id: int, db: AsyncSession = Depends(deps.get_db),
                                   current_user: User = Depends(deps.require_admin),
                                   tenant_id: int = Depends(deps.get_effective_tenant_id)) -> None:
    row = await ignored_indicators.get_entry(db, entry_id, tenant_id=tenant_id)
    await ignored_indicators.delete_entry(db, row=row, user_id=current_user.id)
    await db.commit()
