import json
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional
from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from app.api import deps
from app.core.config import settings
from app.core.login_throttle import get_login_throttle
from app.models.case import Alert, Case
from app.models.tenant import Tenant
from app.models.user import User
from app.models.webhook import Webhook
from app.schemas import case as case_schema
from app.schemas.suppression import FIELD_RE, Conditions
from app.services import alert_dashboard, alert_service, email_intake, pretriage, suppression_service
from app.workflows.events import emit_event

router = APIRouter()
logger = logging.getLogger(__name__)


def get_webhook_redis():
    """Same lazy Redis client as the login throttle; tests override it."""
    return get_login_throttle().redis


async def _webhook_rate_limit(redis, webhook_id: int) -> None:
    """Fixed one-minute window per webhook key (ALERT_WEBHOOK_PER_MINUTE). Fails open like the login throttle."""
    key = f"whrl:{webhook_id}:{int(time.time() // 60)}"
    try:
        n = await redis.incr(key)
        await redis.expire(key, 60, nx=True)
    except Exception as exc:
        logger.warning("webhook limiter unavailable: %s", type(exc).__name__)
        return
    if n > settings.ALERT_WEBHOOK_PER_MINUTE:
        raise HTTPException(status_code=429, detail="Too many alerts for this webhook; slow down",
                            headers={"Retry-After": "60"})


@router.post("/webhook", response_model=case_schema.Alert)
async def ingest_alert(
    *,
    db: AsyncSession = Depends(deps.get_db),
    alert_in: case_schema.AlertWebhookCreate,
    webhook: Webhook = Depends(deps.get_webhook_from_key),
    redis=Depends(get_webhook_redis),
) -> Any:
    """Ingest an alert via a tenant webhook.

    The webhook's API key determines both the destination tenant and the alert
    ``source`` (the webhook's name), so source attribution is authoritative and
    not caller-controlled.

    Idempotent on ``(tenant, source, external_id)``: re-posting an alert that
    already exists returns the existing row and does not re-emit
    ``alert.ingested``. ``ON CONFLICT DO NOTHING`` makes concurrent duplicates
    safe — exactly one insert wins. A new alert matching an active suppression
    rule is stored dismissed and emits nothing.
    """
    await _webhook_rate_limit(redis, webhook.id)
    inserted_id = (await db.execute(
        insert(Alert)
        .values(
            source=webhook.name,
            external_id=alert_in.external_id,
            title=alert_in.title,
            payload=alert_in.payload,
            status="pending",
            severity=alert_in.severity or "medium",
            tenant_id=webhook.tenant_id,
        )
        .on_conflict_do_nothing(constraint="uq_alerts_tenant_source_external")
        .returning(Alert.id)
    )).scalar()
    if inserted_id is not None:
        alert = (await db.execute(select(Alert).where(Alert.id == inserted_id))).scalars().one()
        suppressed = await suppression_service.apply(db, alert)
        await db.commit()
        if suppressed is None:
            emit_event(webhook.tenant_id, "alert.ingested", alert_id=alert.id)
        return alert
    await db.commit()
    # Duplicate: return the existing alert for this natural key.
    return (await db.execute(
        select(Alert).where(
            Alert.tenant_id == webhook.tenant_id,
            Alert.source == webhook.name,
            Alert.external_id == alert_in.external_id,
        )
    )).scalars().one()

@router.get("/", response_model=List[case_schema.Alert])
async def read_alerts(
    response: Response,
    db: AsyncSession = Depends(deps.get_db),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    source: Optional[str] = None,
    where: Optional[str] = Query(None, max_length=8000, description=(
        'JSON list of conditions, all of which must hold: [{"field": "payload.agent_name", "op": "equals", '
        '"value": "test"}]. Fields and ops are those of suppression rules; matching ignores case.')),
    received_from: Optional[datetime] = Query(None, description="Received by sochub at or after this instant."),
    received_before: Optional[datetime] = Query(None, description="Received by sochub before this instant."),
    sort: str = Query("-created_at", pattern="^(-?created_at|-?severity|-?priority)$"),
    pretriage_action: Optional[str] = Query(None, pattern="^(promoted|dismissed|any)$", description=(
        "Only alerts that alert pre-triage promoted or dismissed by itself.")),
    kind: Optional[str] = Query(None, max_length=300, description="One kind of alert, as the dashboard groups them."),
    device: Optional[str] = Query(None, max_length=200, description="Alerts about this host."),
    case_id: Optional[int] = Query(None, ge=1, le=2_147_483_647, description="Alerts promoted into this case."),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Retrieve alerts scoped to tenant, optionally filtered and sorted.

    The body stays a bare list; the total number of matches (ignoring skip/limit) is in `X-Total-Count`.
    """
    q = select(Alert).where(Alert.tenant_id == tenant_id)
    for col, val in ((Alert.status, status), (Alert.severity, severity), (Alert.source, source)):
        if val:
            q = q.where(col == val)
    if received_from:
        q = q.where(Alert.created_at >= received_from)
    if received_before:
        q = q.where(Alert.created_at < received_before)
    if where:
        q = await alert_service.apply_conditions(db, q, _parse_conditions(where))
    if kind:
        q = q.where(alert_dashboard.kind_clause(kind))
    if device:
        q = q.where(alert_dashboard.device_clause(device))
    if case_id:
        q = q.where(Alert.case_id == case_id)
    if pretriage_action:
        acted = Alert.pretriage["action"].as_string()
        q = q.where(acted.isnot(None) if pretriage_action == "any" else acted == pretriage_action)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar_one()
    response.headers["X-Total-Count"] = str(total)
    result = await db.execute(q.order_by(alert_service.SORTS[sort], Alert.id.desc()).offset(skip).limit(limit))
    return result.scalars().all()


def _parse_conditions(raw: str) -> list:
    try:
        conds = TypeAdapter(Conditions).validate_python(json.loads(raw))
    except (ValueError, ValidationError) as e:  # JSONDecodeError is a ValueError
        detail = e.errors(include_url=False, include_input=False, include_context=False) if isinstance(e, ValidationError) else "where must be a JSON list"
        raise HTTPException(status_code=422, detail=detail) from None
    if len(conds) > alert_service.MAX_LIST_CONDITIONS:
        raise HTTPException(status_code=422, detail=f"At most {alert_service.MAX_LIST_CONDITIONS} conditions")
    return [c.model_dump() for c in conds]


@router.get("/dashboard")
async def alerts_dashboard(
    db: AsyncSession = Depends(deps.get_db),
    received_from: Optional[datetime] = Query(None, description="Start of the period. Default: 24 hours before its end."),
    received_before: Optional[datetime] = Query(None, description="End of the period. Default: now."),
    source: Optional[str] = None,
    severity: Optional[str] = None,
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Alerts received in a period: counters (and the period before, to compare), volume by hour or day, the most
    frequent kinds of alert, the devices with the most alerts, sources, severities, suppression rules that
    matched, and the pending backlog by age. Counted over every matching alert of the organization."""
    def aware(dt: datetime) -> datetime:
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    hi = aware(received_before) if received_before else datetime.now(timezone.utc)
    lo = aware(received_from) if received_from else hi - timedelta(hours=24)
    if not timedelta(0) < hi - lo <= alert_dashboard.MAX_SPAN:
        raise HTTPException(status_code=422, detail="The period must end after it starts and cover at most 366 days")
    return await alert_dashboard.dashboard(db, tenant_id, lo, hi, source=source, severity=severity)


@router.get("/fields")
async def alert_fields(
    source: Optional[str] = Query(None, max_length=200),
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Payload fields seen in recent alerts (optionally of one source), for the Alerts field filter."""
    return await alert_service.payload_fields(db, tenant_id, source)


@router.get("/field-values")
async def alert_field_values(
    field: str = Query(..., max_length=600, pattern=FIELD_RE.pattern, description="source, title, severity or payload.<path>"),
    q: Optional[str] = Query(None, max_length=200, description="Only values containing this text (case-insensitive)."),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    source: Optional[str] = None,
    received_from: Optional[datetime] = None,
    received_before: Optional[datetime] = None,
    limit: int = Query(10, ge=1, le=50),
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Value suggestions for a field filter: the most common values of `field` among the alerts the list's other
    filters select (every matching alert, not one page), each with its count."""
    base = select(Alert).where(Alert.tenant_id == tenant_id)
    for col, val in ((Alert.status, status), (Alert.severity, severity), (Alert.source, source)):
        if val:
            base = base.where(col == val)
    if received_from:
        base = base.where(Alert.created_at >= received_from)
    if received_before:
        base = base.where(Alert.created_at < received_before)
    return await alert_service.field_values(db, base, field, q, limit)


@router.get("/sources", response_model=List[str])
async def alert_sources(
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Distinct alert sources in this tenant (for the Alerts source filter)."""
    rows = await db.execute(select(Alert.source).where(Alert.tenant_id == tenant_id, Alert.source != "")
                            .distinct().order_by(Alert.source))
    return list(rows.scalars().all())


async def _get_alert(db: AsyncSession, alert_id: int, tenant_id: int) -> Alert:
    alert = (await db.execute(
        select(Alert).where(Alert.id == alert_id, Alert.tenant_id == tenant_id))).scalars().first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.get("/{alert_id}", response_model=case_schema.Alert)
async def read_alert(
    alert_id: int,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    return await _get_alert(db, alert_id, tenant_id)


@router.patch("/{alert_id}", response_model=case_schema.Alert)
async def update_alert(
    *,
    db: AsyncSession = Depends(deps.get_db),
    alert_id: int,
    body: case_schema.AlertUpdate,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Set an alert's severity and/or owner (owner must be a member of the tenant)."""
    alert = await _get_alert(db, alert_id, tenant_id)
    await alert_service.update_alert(db, alert=alert, data=body.model_dump(exclude_unset=True),
                                     tenant_id=tenant_id, user_id=current_user.id)
    await db.commit()
    await db.refresh(alert)
    return alert


@router.get("/{alert_id}/similar", response_model=List[case_schema.Alert])
async def similar_alerts(
    *,
    db: AsyncSession = Depends(deps.get_db),
    alert_id: int,
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Other tenant alerts sharing at least one indicator (ip/domain/hash/...) with this one."""
    alert = await _get_alert(db, alert_id, tenant_id)
    return await alert_service.similar_alerts(db, alert=alert, tenant_id=tenant_id)


@router.post("/bulk")
async def bulk_alerts(
    *,
    db: AsyncSession = Depends(deps.get_db),
    body: case_schema.AlertBulk,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Dismiss or promote many alerts at once. Ids outside the tenant are skipped, never touched."""
    case = None
    if body.action == "promote":
        case = (await db.execute(select(Case).where(
            Case.id == body.case_id, Case.tenant_id == tenant_id))).scalars().first() if body.case_id else None
        if not case:
            raise HTTPException(status_code=404, detail="Case not found")
    alerts = (await db.execute(select(Alert).where(
        Alert.id.in_(body.ids), Alert.tenant_id == tenant_id))).scalars().all()
    for alert in alerts:
        if case:
            await alert_service.promote_alert(db, alert=alert, case=case, user_id=current_user.id)
        else:
            await alert_service.dismiss_alert(db, alert=alert, user_id=current_user.id, reason=body.reason, bulk=True)
    await db.commit()
    if case:
        for alert in alerts:
            await email_intake.copy_email_evidence(alert=alert, case_id=case.id, user_id=current_user.id)
    found = {a.id for a in alerts}
    ids = list(dict.fromkeys(body.ids))
    return {"updated": [i for i in ids if i in found], "skipped": [i for i in ids if i not in found]}


@router.post("/{alert_id}/promote/{case_id}", response_model=case_schema.Alert)
async def promote_alert_to_case(
    *,
    db: AsyncSession = Depends(deps.get_db),
    alert_id: int,
    case_id: int,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Link an alert to a case (promote). Both must belong to tenant."""
    alert = await _get_alert(db, alert_id, tenant_id)
    result_case = await db.execute(
        select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id)
    )
    case = result_case.scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    await alert_service.promote_alert(db, alert=alert, case=case, user_id=current_user.id)
    await db.commit()
    await email_intake.copy_email_evidence(alert=alert, case_id=case.id, user_id=current_user.id)
    await db.refresh(alert)
    return alert

@router.post("/{alert_id}/reopen", response_model=case_schema.Alert)
async def reopen_alert(
    *,
    db: AsyncSession = Depends(deps.get_db),
    alert_id: int,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Put a dismissed alert back in the queue as pending. Alert pre-triage never acts on it again."""
    alert = await _get_alert(db, alert_id, tenant_id)
    if alert.status != "dismissed":
        raise HTTPException(status_code=409, detail=f"Only a dismissed alert can be reopened; this one is {alert.status}")
    await pretriage.reopen(db, alert=alert, user_id=current_user.id)
    await db.commit()
    await db.refresh(alert)
    return alert


@router.post("/{alert_id}/dismiss", response_model=case_schema.Alert)
async def dismiss_alert(
    *,
    db: AsyncSession = Depends(deps.get_db),
    alert_id: int,
    body: Optional[case_schema.AlertDismiss] = Body(None),
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Mark an alert as dismissed, with an optional reason. Tenant-scoped."""
    alert = await _get_alert(db, alert_id, tenant_id)
    await alert_service.dismiss_alert(db, alert=alert, user_id=current_user.id, reason=body.reason if body else None)
    await db.commit()
    await db.refresh(alert)
    return alert
