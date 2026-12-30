"""Central lists of ignored indicators: super admins keep them, admins subscribe their organization."""
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.models.user import User
from app.schemas.ignored_indicator import (IgnoredIndicatorCreate, IgnoredIndicatorOut, IgnoredIndicatorUpdate,
                                           IgnoredListCreate, IgnoredListOut, IgnoredListUpdate)
from app.services import ignored_indicators, ignored_lists

router = APIRouter()


async def _one(db: AsyncSession, list_id: int, *, tenant_id: Optional[int], manage: bool) -> dict:
    return (await ignored_lists.overview(db, tenant_id=tenant_id, manage=manage, list_id=list_id))[0]


# ---- organizations ----

@router.get("/", response_model=List[IgnoredListOut])
async def read_lists(db: AsyncSession = Depends(deps.get_db),
                     current_user: User = Depends(deps.get_current_active_user),
                     tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """The shared lists, and any the organization still subscribes to that is not shared any more (no effect)."""
    return await ignored_lists.overview(db, tenant_id=tenant_id, manage=False)


@router.put("/{list_id}/subscription", response_model=IgnoredListOut)
async def subscribe(list_id: int, db: AsyncSession = Depends(deps.get_db),
                    current_user: User = Depends(deps.require_admin),
                    tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    row = await ignored_lists.get_list(db, list_id, shared_only=True)
    await ignored_lists.subscribe(db, row=row, tenant_id=tenant_id, user_id=current_user.id)
    await db.commit()
    return await _one(db, list_id, tenant_id=tenant_id, manage=False)


@router.delete("/{list_id}/subscription", status_code=204)
async def unsubscribe(list_id: int, db: AsyncSession = Depends(deps.get_db),
                      current_user: User = Depends(deps.require_admin),
                      tenant_id: int = Depends(deps.get_effective_tenant_id)) -> None:
    await ignored_lists.unsubscribe(db, list_id=list_id, tenant_id=tenant_id, user_id=current_user.id)
    await db.commit()


@router.get("/{list_id}/entries", response_model=List[IgnoredIndicatorOut])
async def read_list_entries(list_id: int, db: AsyncSession = Depends(deps.get_db),
                            current_user: User = Depends(deps.get_current_active_user)) -> Any:
    """The entries of a shared list; super admins also read lists that are not shared. `created_by` is for super admins
    only: it would identify the author of a list that does not show one."""
    if deps._active_role(current_user) is None:  # signed in, but a member of no active organization
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    await ignored_lists.get_list(db, list_id, shared_only=not current_user.is_super_admin)
    entries = [IgnoredIndicatorOut.model_validate(e) for e in await ignored_indicators.list_entries(db, list_id=list_id)]
    return entries if current_user.is_super_admin else [e.model_copy(update={"created_by": None}) for e in entries]


# ---- super admins ----

@router.get("/manage", response_model=List[IgnoredListOut])
async def manage_lists(db: AsyncSession = Depends(deps.get_db),
                       current_user: User = Depends(deps.require_super_admin)) -> Any:
    """Every list, shared or not, with the number of organizations that subscribe. `subscribed` is for the selected
    organization, if any."""
    return await ignored_lists.overview(db, tenant_id=getattr(current_user, "_active_tenant_id", None), manage=True)


@router.post("/", response_model=IgnoredListOut, status_code=201)
async def create_list(body: IgnoredListCreate, db: AsyncSession = Depends(deps.get_db),
                      current_user: User = Depends(deps.require_super_admin)) -> Any:
    """Records you and the organization you are working in as its author; `show_author` lets organizations see both."""
    row = await ignored_lists.create_list(
        db, user_id=current_user.id, author_tenant_id=getattr(current_user, "_active_tenant_id", None), **body.model_dump())
    list_id = row.id
    await db.commit()
    return await _one(db, list_id, tenant_id=None, manage=True)


@router.put("/{list_id}", response_model=IgnoredListOut)
async def update_list(list_id: int, body: IgnoredListUpdate, db: AsyncSession = Depends(deps.get_db),
                      current_user: User = Depends(deps.require_super_admin)) -> Any:
    """Rename or describe a list, show or hide its author, share it, or stop sharing it: its subscriptions then have no
    effect."""
    row = await ignored_lists.get_list(db, list_id, shared_only=False)
    await ignored_lists.update_list(db, row=row, user_id=current_user.id, data=body.model_dump(exclude_unset=True))
    await db.commit()
    return await _one(db, list_id, tenant_id=None, manage=True)


@router.delete("/{list_id}", status_code=204)
async def delete_list(list_id: int, db: AsyncSession = Depends(deps.get_db),
                      current_user: User = Depends(deps.require_super_admin)) -> None:
    row = await ignored_lists.get_list(db, list_id, shared_only=False)
    await ignored_lists.delete_list(db, row=row, user_id=current_user.id)
    await db.commit()


@router.post("/{list_id}/entries", response_model=IgnoredIndicatorOut, status_code=201)
async def create_list_entry(list_id: int, body: IgnoredIndicatorCreate, db: AsyncSession = Depends(deps.get_db),
                            current_user: User = Depends(deps.require_super_admin)) -> Any:
    ignored = await ignored_lists.get_list(db, list_id, shared_only=False)
    row = await ignored_lists.create_entry(db, row=ignored, user_id=current_user.id, **body.model_dump())
    await db.commit()
    await db.refresh(row)
    return row


@router.put("/{list_id}/entries/{entry_id}", response_model=IgnoredIndicatorOut)
async def update_list_entry(list_id: int, entry_id: int, body: IgnoredIndicatorUpdate,
                            db: AsyncSession = Depends(deps.get_db),
                            current_user: User = Depends(deps.require_super_admin)) -> Any:
    ignored = await ignored_lists.get_list(db, list_id, shared_only=False)
    row = await ignored_indicators.get_entry(db, entry_id, list_id=list_id)
    await ignored_lists.update_entry(db, row=ignored, entry=row, user_id=current_user.id,
                                     data=body.model_dump(exclude_unset=True))
    await db.commit()
    await db.refresh(row)
    return row


@router.delete("/{list_id}/entries/{entry_id}", status_code=204)
async def delete_list_entry(list_id: int, entry_id: int, db: AsyncSession = Depends(deps.get_db),
                            current_user: User = Depends(deps.require_super_admin)) -> None:
    ignored = await ignored_lists.get_list(db, list_id, shared_only=False)
    row = await ignored_indicators.get_entry(db, entry_id, list_id=list_id)
    await ignored_lists.delete_entry(db, row=ignored, entry=row, user_id=current_user.id)
    await db.commit()
