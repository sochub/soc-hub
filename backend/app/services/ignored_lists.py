"""Central lists of ignored indicators: super admins keep and share them, admins subscribe their organization.

A subscription follows the list (nothing is copied), so an entry that is added, expires or is deleted takes effect
for every subscriber. All mutations only flush; the caller commits.

Audit: changes to a list are platform-level rows (tenant_id NULL) naming the super admin. Each one that changes how a
subscriber's alerts are rated is also written to that organization's own log, without naming anybody there."""
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import HTTPException
from sqlalchemy import JSON, case, func, insert, literal, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.context import request_id_var
from app.audit.redact import scrub
from app.models.audit_log import AuditLog
from app.models.ignored_indicator import IgnoredIndicator, IgnoredList, IgnoredListSubscription
from app.models.tenant import Tenant
from app.models.user import User
from app.services import ignored_indicators
from app.services.ignored_indicators import MAX_ENTRIES, MAX_LISTS, unexpired
from app.utils.audit import create_audit_log

_NOT_FOUND = "Ignored list not found"


async def shared_patterns(db: AsyncSession, tenant_id: int, now: datetime) -> Dict[str, str]:
    """{pattern: name of its list}: the unexpired entries of the lists the organization subscribes to, while they are
    shared. When two lists have the same pattern, the first by name is given."""
    # Starts from the few subscriptions and reads their entries through the (list_id, pattern) index. Asked for together
    # with the organization's own entries (an OR over both) it scanned every organization's.
    rows = (await db.execute(
        select(IgnoredIndicator.pattern, IgnoredList.name)
        .join(IgnoredList, IgnoredList.id == IgnoredIndicator.list_id)
        .join(IgnoredListSubscription, IgnoredListSubscription.list_id == IgnoredList.id)
        .where(IgnoredListSubscription.tenant_id == tenant_id, IgnoredList.shared.is_(True), unexpired(now))
        .order_by(IgnoredList.name.desc(), IgnoredIndicator.id).limit(MAX_ENTRIES * MAX_LISTS))).all()
    return {pattern: name for pattern, name in rows}


async def _tell_subscribers(db: AsyncSession, row: IgnoredList, action: str, changes: Dict[str, Any]) -> None:
    """One audit row per subscribing organization, in one statement however many there are. No user: the super admin is
    not theirs to see (the platform row of the same request_id names them)."""
    cols = {"category": literal("change"), "entity_type": literal("ignored_list"), "entity_id": literal(row.id),
            "action": literal(action), "changes": literal(scrub({"list": row.name, **changes}), JSON),
            "actor": literal("super_admin"), "request_id": literal(request_id_var.get()),
            "tenant_id": IgnoredListSubscription.tenant_id}
    await db.execute(insert(AuditLog).from_select(
        list(cols), select(*cols.values()).where(IgnoredListSubscription.list_id == row.id)))


async def overview(db: AsyncSession, *, tenant_id: Optional[int], manage: bool,
                   list_id: Optional[int] = None) -> List[Dict[str, Any]]:
    """The lists by name with their entry counts. An organization sees what is shared and what it subscribes to;
    ``manage`` (super admins) sees every list and how many organizations subscribe. Of a list that is not shared any more
    a subscriber only gets the name, to recognise what it can leave."""
    now = datetime.now(timezone.utc)
    subscribed = select(IgnoredListSubscription.list_id).where(IgnoredListSubscription.tenant_id == tenant_id)
    # Organizations read the author where the list shows it, so only the name: never an email address.
    q = (select(IgnoredList, IgnoredList.id.in_(subscribed), User.full_name, Tenant.name)
         .outerjoin(User, User.id == IgnoredList.created_by)
         .outerjoin(Tenant, Tenant.id == IgnoredList.author_tenant_id)
         .order_by(func.lower(IgnoredList.name), IgnoredList.id))
    if not manage:
        q = q.where(or_(IgnoredList.shared.is_(True), IgnoredList.id.in_(subscribed)))
    if list_id is not None:
        q = q.where(IgnoredList.id == list_id)
    lists = (await db.execute(q.limit(MAX_LISTS))).all()
    ids = [x.id for x, *_ in lists]
    active = func.count(case((unexpired(now), 1)))
    counts = {lid: (a, n - a) for lid, a, n in (await db.execute(
        select(IgnoredIndicator.list_id, active, func.count()).where(IgnoredIndicator.list_id.in_(ids))
        .group_by(IgnoredIndicator.list_id))).all()}
    subs: Dict[int, int] = {}
    if manage:
        subs = {lid: n for lid, n in (await db.execute(
            select(IgnoredListSubscription.list_id, func.count()).where(IgnoredListSubscription.list_id.in_(ids))
            .group_by(IgnoredListSubscription.list_id))).all()}
    lists = [(x, mine, author, org, manage or x.shared) for x, mine, author, org in lists]
    return [{"id": x.id, "name": x.name, "description": x.description if visible else None, "shared": x.shared, "subscribed": mine,
             "show_author": x.show_author, "author": author if manage or (visible and x.show_author) else None,
             "author_organization": organization if manage or (visible and x.show_author) else None,
             "entries": counts.get(x.id, (0, 0))[0] if visible else 0,
             "expired": counts.get(x.id, (0, 0))[1] if visible else 0,
             "subscribers": subs.get(x.id, 0) if manage else None} for x, mine, author, organization, visible in lists]


async def get_list(db: AsyncSession, list_id: int, *, shared_only: bool) -> IgnoredList:
    """404 when it does not exist or, with ``shared_only``, is not shared."""
    row = (await db.execute(select(IgnoredList).where(IgnoredList.id == list_id))).scalars().first()
    if row is None or (shared_only and not row.shared):
        raise HTTPException(status_code=404, detail=_NOT_FOUND)
    return row


def _name_taken(name: str) -> HTTPException:
    return HTTPException(status_code=409, detail=f"A list named {name} already exists.")


async def create_list(db: AsyncSession, *, user_id: int, author_tenant_id: Optional[int], name: str,
                      description: Optional[str], shared: bool, show_author: bool = False) -> IgnoredList:
    """``author_tenant_id``: the organization the super admin has selected, if any."""
    if (await db.execute(select(func.count()).select_from(IgnoredList))).scalar_one() >= MAX_LISTS:
        raise HTTPException(status_code=409, detail=f"There are already {MAX_LISTS} lists. Delete one first.")
    if author_tenant_id is not None:  # the one in the token may be gone by now
        author_tenant_id = (await db.execute(select(Tenant.id).where(Tenant.id == author_tenant_id))).scalar()
    row = IgnoredList(name=name, description=description or None, shared=shared, created_by=user_id,
                      author_tenant_id=author_tenant_id, show_author=show_author)
    try:
        async with db.begin_nested():
            db.add(row)
    except IntegrityError:
        raise _name_taken(name) from None
    await create_audit_log(db=db, entity_type="ignored_list", entity_id=row.id, action="create", tenant_id=None,
                           user_id=user_id, changes={"name": name, "description": row.description, "shared": shared,
                                             "show_author": show_author})
    return row


async def update_list(db: AsyncSession, *, row: IgnoredList, user_id: int, data: Dict[str, Any]) -> None:
    """``data`` is ``IgnoredListUpdate.model_dump(exclude_unset=True)``; a null name, shared or show_author is left as it is."""
    data = {k: (v or None) if k == "description" else v for k, v in data.items() if v is not None or k == "description"}
    changes = {k: {"from": getattr(row, k), "to": v} for k, v in data.items() if getattr(row, k) != v}
    if not changes:
        return
    list_id = row.id
    try:
        async with db.begin_nested():
            for k in changes:
                setattr(row, k, data[k])
    except IntegrityError:
        raise _name_taken(data["name"]) from None
    await create_audit_log(db=db, entity_type="ignored_list", entity_id=list_id, action="update", tenant_id=None,
                           user_id=user_id, changes={"list": row.name, **changes})
    if "shared" in changes:
        await _tell_subscribers(db, row, "shared" if row.shared else "unshared", {})
    elif "name" in changes and row.shared:
        await _tell_subscribers(db, row, "renamed", {"name": changes["name"]})


async def delete_list(db: AsyncSession, *, row: IgnoredList, user_id: int) -> None:
    """Its entries and subscriptions go with it (ON DELETE CASCADE), so the audit row says how many there were."""
    entries = select(func.count()).select_from(IgnoredIndicator).where(IgnoredIndicator.list_id == row.id)
    subs = select(func.count()).select_from(IgnoredListSubscription).where(IgnoredListSubscription.list_id == row.id)
    await create_audit_log(db=db, entity_type="ignored_list", entity_id=row.id, action="delete", tenant_id=None,
                           user_id=user_id, changes={"name": row.name, "entries": (await db.execute(entries)).scalar_one(),
                                                     "subscribers": (await db.execute(subs)).scalar_one()})
    await _tell_subscribers(db, row, "deleted", {})
    await db.delete(row)
    await db.flush()


async def create_entry(db: AsyncSession, *, row: IgnoredList, user_id: int, pattern: str, note: str,
                       days: Optional[int]) -> IgnoredIndicator:
    entry = await ignored_indicators.create_entry(db, list_id=row.id, user_id=user_id, pattern=pattern, note=note, days=days)
    if row.shared:
        await _tell_subscribers(db, row, "entry_added", {
            "pattern": pattern, "expires_at": entry.expires_at.isoformat() if entry.expires_at else None})
    return entry


async def update_entry(db: AsyncSession, *, row: IgnoredList, entry: IgnoredIndicator, user_id: int,
                       data: Dict[str, Any]) -> None:
    changes = await ignored_indicators.update_entry(db, row=entry, user_id=user_id, data=data)
    if row.shared and "expires_at" in changes:  # a new note rates nothing differently
        await _tell_subscribers(db, row, "entry_renewed", {"pattern": entry.pattern, "expires_at": changes["expires_at"]})


async def delete_entry(db: AsyncSession, *, row: IgnoredList, entry: IgnoredIndicator, user_id: int) -> None:
    pattern = entry.pattern
    await ignored_indicators.delete_entry(db, row=entry, user_id=user_id)
    if row.shared:
        await _tell_subscribers(db, row, "entry_deleted", {"pattern": pattern})


async def subscribe(db: AsyncSession, *, row: IgnoredList, tenant_id: int, user_id: int) -> None:
    """Idempotent, also when two admins click at once."""
    new = (await db.execute(pg_insert(IgnoredListSubscription).values(
        tenant_id=tenant_id, list_id=row.id, created_by=user_id).on_conflict_do_nothing(
        constraint="uq_ignored_list_subscription").returning(IgnoredListSubscription.id))).scalar()
    if new is not None:
        await create_audit_log(db=db, entity_type="ignored_list", entity_id=row.id, action="subscribe",
                               tenant_id=tenant_id, user_id=user_id, changes={"name": row.name})


async def unsubscribe(db: AsyncSession, *, list_id: int, tenant_id: int, user_id: int) -> None:
    """Also for a list that is no longer shared. 404 when the organization does not subscribe to it."""
    found = (await db.execute(
        select(IgnoredListSubscription, IgnoredList.name).join(IgnoredList, IgnoredList.id == IgnoredListSubscription.list_id)
        .where(IgnoredListSubscription.list_id == list_id, IgnoredListSubscription.tenant_id == tenant_id))).first()
    if found is None:
        raise HTTPException(status_code=404, detail=_NOT_FOUND)
    await create_audit_log(db=db, entity_type="ignored_list", entity_id=list_id, action="unsubscribe",
                           tenant_id=tenant_id, user_id=user_id, changes={"name": found.name})
    await db.delete(found[0])
    await db.flush()
