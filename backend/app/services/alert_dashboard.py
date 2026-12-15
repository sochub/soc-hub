"""The alerts dashboard: what arrived in a period, what kind, from which devices, and what is still waiting.

Every number is counted in SQL over all matching alerts of the organization, never over a loaded page. Alerts
are grouped by kind (`alerts.fingerprint`) and by device (`alerts.device`); both are stamped by the minute sweep
(app.tasks.pretriage), so an alert that just arrived is grouped by its source and title until then and counts
for no device. The numbers are alerts received by sochub, not log volume.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import Alert
from app.models.suppression_rule import SuppressionRule

TOP = 10
HOURLY_UP_TO = timedelta(hours=72)   # longer periods are charted by day
MAX_SPAN = timedelta(days=366)
_HIGH = Alert.severity.in_(("critical", "high"))
_PENDING = Alert.status == "pending"
# An alert the sweep has not stamped yet is its own kind by source and title.
KIND = func.coalesce(Alert.fingerprint, func.lower(Alert.source) + "|" + func.lower(Alert.title))


def kind_clause(kind: str):
    """Alerts of one kind, as the dashboard groups them (the list's `kind` filter)."""
    return KIND == kind


def _n(cond=None):
    return func.count() if cond is None else func.count().filter(cond)


async def dashboard(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime, *, source: Optional[str] = None,
                    severity: Optional[str] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    scope = [Alert.tenant_id == tenant_id]
    if source:
        scope.append(Alert.source == source)
    if severity:
        scope.append(Alert.severity == severity)
    period = and_(*scope, Alert.created_at >= lo, Alert.created_at < hi)
    acted = Alert.pretriage["action"].as_string()
    by_rule = Alert.suppression_rule_id.isnot(None)

    c = (await db.execute(select(
        _n(), _n(_PENDING), _n(and_(_PENDING, _HIGH)), _n(Alert.status == "promoted"),
        _n(and_(Alert.status == "dismissed", by_rule)), _n(and_(Alert.status == "dismissed", acted == "dismissed")),
        _n(Alert.status == "dismissed"), _n(acted == "promoted"), _n(Alert.fingerprint.is_(None)),
    ).where(period))).one()
    previous = (await db.execute(select(func.count()).select_from(Alert).where(
        *scope, Alert.created_at >= lo - (hi - lo), Alert.created_at < lo))).scalar_one()
    counters = {"total": c[0], "previous_total": previous, "pending": c[1], "pending_high": c[2], "promoted": c[3],
                "suppressed": c[4], "dismissed_by_pretriage": c[5], "dismissed_by_people": c[6] - c[4] - c[5],
                "promoted_by_pretriage": c[7]}

    unit = "hour" if hi - lo <= HOURLY_UP_TO else "day"
    bucket = func.date_trunc(unit, func.timezone("UTC", Alert.created_at))
    rows = {r[0].replace(tzinfo=timezone.utc): (r[1], r[2]) for r in await db.execute(
        select(bucket, _n(), _n(_HIGH)).where(period).group_by(bucket))}
    step = timedelta(hours=1) if unit == "hour" else timedelta(days=1)
    at = lo.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
    at = at if unit == "hour" else at.replace(hour=0)
    series: List[dict] = []
    while at < hi:  # every bucket of the period, empty ones too, so a quiet hour reads as zero
        total, high = rows.get(at, (0, 0))
        series.append({"t": at.isoformat(), "total": total, "high": high})
        at += step

    async def grouped(key, *extra, where=None, order=None, limit=TOP):
        q = select(key, _n(), _n(_HIGH), _n(_PENDING), *extra).where(period, *(where or [])).group_by(key)
        return (await db.execute(q.order_by((order if order is not None else _n()).desc(), key).limit(limit))).all()

    detections = [{"kind": k, "title": title, "source": src, "count": n, "high": high, "pending": pending}
                  for k, n, high, pending, title, src in await grouped(KIND, func.min(Alert.title), func.min(Alert.source))]
    has_device = [Alert.device.isnot(None)]
    devices = [{"device": d, "count": n, "high": high, "pending": pending}
               for d, n, high, pending in await grouped(Alert.device, where=has_device)]
    devices_high = [{"device": d, "count": n, "high": high, "pending": pending}
                    for d, n, high, pending in await grouped(Alert.device, where=[*has_device, _HIGH], order=_n(_HIGH))]
    by_source = [{"source": s, "count": n} for s, n, _, _ in await grouped(Alert.source)]
    by_severity = {s: n for s, n, _, _ in await grouped(Alert.severity)}
    rules = [{"rule_id": rid, "name": name, "count": n} for rid, name, n in await db.execute(
        select(Alert.suppression_rule_id, SuppressionRule.name, func.count())
        .join(SuppressionRule, SuppressionRule.id == Alert.suppression_rule_id)
        .where(period, by_rule, SuppressionRule.tenant_id == tenant_id)
        .group_by(Alert.suppression_rule_id, SuppressionRule.name).order_by(func.count().desc()).limit(TOP))]

    # The backlog: every pending alert in scope, whenever it arrived (the period would hide the oldest ones).
    backlog = and_(*scope, _PENDING)
    age = lambda hours: Alert.created_at < now - timedelta(hours=hours)  # noqa: E731
    b = (await db.execute(select(_n(), _n(age(1)), _n(age(4)), _n(age(24))).where(backlog))).one()
    oldest = (await db.execute(select(Alert.id, Alert.title, Alert.severity, Alert.source, Alert.created_at)
                               .where(backlog).order_by(Alert.created_at, Alert.id).limit(5))).all()
    return {
        "from": lo.isoformat(), "to": hi.isoformat(), "bucket": unit, "counters": counters, "series": series,
        "top_detections": detections, "top_devices": devices, "top_devices_high": devices_high,
        "by_source": by_source, "by_severity": by_severity, "suppression_rules": rules,
        "pending_age": {"total": b[0], "under_1h": b[0] - b[1], "1h_to_4h": b[1] - b[2], "4h_to_24h": b[2] - b[3],
                        "over_24h": b[3],
                        "oldest": [{"id": i, "title": t, "severity": sev, "source": src, "created_at": at_.isoformat()}
                                   for i, t, sev, src, at_ in oldest]},
        "not_grouped_yet": c[8],
    }


def device_clause(device: str):
    return Alert.device == device.strip().lower()
