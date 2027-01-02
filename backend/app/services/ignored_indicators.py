"""Ignored indicators: addresses and domains many unrelated alerts share (a CDN, a public resolver), kept per
organization by its admins, and on central lists kept by super admins that organizations can subscribe to
(app.services.ignored_lists). Alert pre-triage does not count a match on one (app.services.pretriage).

An entry covers the address or domain itself, never a URL or a file hash: attackers host files on CDNs too. Entries
expire unless a person says never, because address ranges change owner. All mutations only flush; the caller commits."""
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.enrichment.indicators import normalise
from app.models.ignored_indicator import IgnoredIndicator
from app.utils.audit import create_audit_log
from app.utils.copilot_heuristics import _TWO_LEVEL_SUFFIXES

DEFAULT_DAYS = 90
MAX_DAYS = 365
MAX_ENTRIES = 500      # per organization and per central list, expired ones included
MAX_LISTS = 50         # central lists
MIN_PREFIX = 8         # the widest range accepted; the largest CDN blocks are /10 to /12


def normalise_pattern(raw: str) -> str:
    """The one spelling an entry is stored and compared in. Raises ValueError with a message for the person."""
    v = (raw or "").strip().lower()
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        net = None
    if net is not None:
        if net.version != 4:
            raise ValueError("Only IPv4 is supported: pre-triage does not read IPv6 addresses from alerts")
        if net.prefixlen < MIN_PREFIX:
            raise ValueError(f"The range is too broad: use /{MIN_PREFIX} or narrower")
        return str(net.network_address) if net.prefixlen == 32 else str(net)
    wildcard = v.startswith("*.")
    domain = normalise("domain", v[2:] if wildcard else v)
    if domain is None or domain[1] in _TWO_LEVEL_SUFFIXES:
        raise ValueError("Enter an IPv4 address, a CIDR range, a domain, or *.domain for its subdomains")
    return f"*.{domain[1]}" if wildcard else domain[1]


def covering(indicators: Iterable[Dict[str, str]], patterns: Iterable[str]) -> Dict[str, str]:
    """{value: the narrowest pattern covering it} for the ip and domain indicators (`detect_indicators` items)."""
    nets, names = {}, set()
    for p in patterns:
        try:
            nets[ipaddress.ip_network(p)] = p
        except ValueError:
            names.add(p)
    prefixes = sorted({n.prefixlen for n in nets}, reverse=True)
    out: Dict[str, str] = {}
    for i in indicators:
        value = i["value"]
        if value in out:
            continue
        if i["artifact_type"] == "ip":
            candidates = (nets.get(ipaddress.ip_network((value, n), strict=False)) for n in prefixes)
        elif i["artifact_type"] == "domain":
            labels = value.lower().split(".")
            tries = [".".join(labels), *("*." + ".".join(labels[n:]) for n in range(1, len(labels)))]
            candidates = (t if t in names else None for t in tries)
        else:
            continue
        hit = next((c for c in candidates if c), None)
        if hit:
            out[value] = hit
    return out


def unexpired(now: datetime):
    return or_(IgnoredIndicator.expires_at.is_(None), IgnoredIndicator.expires_at > now)


async def active_patterns(db: AsyncSession, tenant_id: int, now: datetime) -> List[str]:
    """The organization's own; those of the lists it subscribes to are ignored_lists.shared_patterns."""
    return list((await db.execute(select(IgnoredIndicator.pattern).where(
        IgnoredIndicator.tenant_id == tenant_id, unexpired(now)).limit(MAX_ENTRIES))).scalars())


def _owned_by(tenant_id: Optional[int], list_id: Optional[int]):
    """The rows of one organization, or of one central list. Exactly one of the two is given."""
    if (tenant_id is None) == (list_id is None):
        raise ValueError("an entry belongs to an organization or to a list")
    return IgnoredIndicator.list_id == list_id if tenant_id is None else IgnoredIndicator.tenant_id == tenant_id


async def list_entries(db: AsyncSession, *, tenant_id: Optional[int] = None,
                       list_id: Optional[int] = None) -> List[IgnoredIndicator]:
    """Every entry, expired ones too, the next to expire first and those that never do last."""
    return list((await db.execute(select(IgnoredIndicator).where(_owned_by(tenant_id, list_id))
                                  .order_by(IgnoredIndicator.expires_at.nulls_last(), IgnoredIndicator.id)
                                  .limit(MAX_ENTRIES))).scalars())


async def get_entry(db: AsyncSession, entry_id: int, *, tenant_id: Optional[int] = None,
                    list_id: Optional[int] = None) -> IgnoredIndicator:
    row = (await db.execute(select(IgnoredIndicator).where(
        IgnoredIndicator.id == entry_id, _owned_by(tenant_id, list_id)))).scalars().first()
    if row is None:
        raise HTTPException(status_code=404, detail="Ignored indicator not found")
    return row


def _expiry(days: Optional[int]) -> Optional[datetime]:
    return None if days is None else datetime.now(timezone.utc) + timedelta(days=days)


def _iso(at: Optional[datetime]) -> Optional[str]:
    return at.isoformat() if at else None


def _list_ref(list_id: Optional[int]) -> Dict[str, Any]:
    return {} if list_id is None else {"list_id": list_id}


async def create_entry(db: AsyncSession, *, tenant_id: Optional[int] = None, list_id: Optional[int] = None,
                       user_id: Optional[int], pattern: str, note: str, days: Optional[int]) -> IgnoredIndicator:
    """``pattern`` is already normalised (IgnoredIndicatorCreate); ``days`` None = never expires."""
    count = (await db.execute(select(func.count()).select_from(IgnoredIndicator).where(
        _owned_by(tenant_id, list_id)))).scalar_one()
    if count >= MAX_ENTRIES:
        raise HTTPException(status_code=409, detail=f"The list is full ({MAX_ENTRIES} entries). Delete some first.")
    row = IgnoredIndicator(tenant_id=tenant_id, list_id=list_id, created_by=user_id, pattern=pattern, note=note,
                           expires_at=_expiry(days))
    try:
        async with db.begin_nested():
            db.add(row)
    except IntegrityError:
        raise HTTPException(status_code=409, detail=f"{pattern} is already on the list. Renew it instead.") from None
    await create_audit_log(db=db, entity_type="ignored_indicator", entity_id=row.id, action="create",
                           tenant_id=tenant_id, user_id=user_id,
                           changes={"pattern": pattern, "note": note, "expires_at": _iso(row.expires_at),
                                    **_list_ref(list_id)})
    return row


async def update_entry(db: AsyncSession, *, row: IgnoredIndicator, user_id: Optional[int],
                       data: Dict[str, Any]) -> Dict[str, Any]:
    """``data`` is ``IgnoredIndicatorUpdate.model_dump(exclude_unset=True)``: change the note, renew the entry (days
    None = never expires), or both. The pattern never changes: that is another entry. Returns the changes."""
    note = data.get("note")
    changes: Dict[str, Any] = {}
    if note is not None and note != row.note:
        changes["note"] = {"from": row.note, "to": note}
        row.note = note
    if "days" in data and not (data["days"] is None and row.expires_at is None):
        new = _expiry(data["days"])
        changes["expires_at"] = {"from": _iso(row.expires_at), "to": _iso(new)}
        row.expires_at = new
    if changes:
        await create_audit_log(db=db, entity_type="ignored_indicator", entity_id=row.id, action="update",
                               tenant_id=row.tenant_id, user_id=user_id, changes={"pattern": row.pattern, **changes,
                                                                                     **_list_ref(row.list_id)})
    return changes


async def delete_entry(db: AsyncSession, *, row: IgnoredIndicator, user_id: Optional[int]) -> None:
    await create_audit_log(db=db, entity_type="ignored_indicator", entity_id=row.id, action="delete",
                           tenant_id=row.tenant_id, user_id=user_id, changes={"pattern": row.pattern, "note": row.note,
                                                                                 **_list_ref(row.list_id)})
    await db.delete(row)
    await db.flush()
