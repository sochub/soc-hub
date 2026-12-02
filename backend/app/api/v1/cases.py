from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional
from urllib.parse import urlencode
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import case as sql_case, cast, func, or_
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import selectinload
from sqlalchemy.orm.attributes import set_committed_value

from app.audit.context import audit_read
from app.escalations import service as esc
from app.api import deps
from app.models.case import AVOIDABLE, Case, CaseSeverity, CaseStatus, TimelineEvent
from app.models.tenant import Tenant
from app.models.membership import TenantMembership
from app.models.slack_integration import SlackIntegration
from app.models.user import User
from app.services import case_delete, case_service, checklists, status_history, task_service
from app.services.slack_service import SlackError, load_integration
from app.schemas import case as case_schema
from app.services.case_service import (
    add_timeline_note, apply_case_update, check_case_update, create_case_record, delete_timeline_note, edit_timeline_note,
)
from app.notifications import service as notif_service
from app.utils.roles import resolve_active_role
from app.utils.audit import create_audit_log
from app.utils.versioning import check_version
from app.services.milestones import MilestoneConflict, case_milestones, set_milestones
from app.utils.sla import compute_sla_state, load_policy_overrides
from app.tasks.triage import run_case_triage_task
from app.workflows.events import emit_event

router = APIRouter()


async def _attach_sla(db: AsyncSession, tenant_id: int, cases: List[Case]) -> List[Case]:
    """Compute SLA status and set it as transient attributes on each case ORM
    object — the response schema reads them via from_attributes, same as any
    stored column."""
    if not cases:
        return cases
    policy_overrides = await load_policy_overrides(db, tenant_id)
    for case in cases:
        state = compute_sla_state(case, policy_overrides)
        case.sla_response_target_minutes = state["response_target_minutes"]
        case.sla_response_status = state["response_status"]
        case.sla_response_due_at = state["response_due_at"]
        case.sla_resolution_target_minutes = state["resolution_target_minutes"]
        case.sla_resolution_status = state["resolution_status"]
        case.sla_resolution_due_at = state["resolution_due_at"]
        case.sla_overall_status = state["overall_status"]
    await _attach_war_room(db, tenant_id, cases)
    summaries = await esc.case_summaries(db, tenant_id, [c.id for c in cases])
    for case in cases:
        case.escalation = summaries.get(case.id)
    return cases


SILENT_AFTER = timedelta(minutes=10)


def war_room_url(team_id: Optional[str], channel_id: str) -> str:
    """Deep link to the channel. team_id is only learned by the integration's Test call, so without it
    fall back to Slack's app_redirect, which resolves the channel in the viewer's signed-in workspace."""
    if team_id:
        return f"https://app.slack.com/client/{team_id}/{channel_id}"
    return f"https://slack.com/app_redirect?{urlencode({'channel': channel_id})}"


async def _attach_war_room(db: AsyncSession, tenant_id: int, cases: List[Case]) -> None:
    """Set war_room_url / war_room_silent. Silent = listening, room older than 10 min, and no message
    event seen from Slack since the room was created."""
    rooms = [c for c in cases if c.slack_channel_id]
    if not rooms:
        return
    integ = (await db.execute(select(SlackIntegration).where(SlackIntegration.tenant_id == tenant_id))).scalars().first()
    now = datetime.now(timezone.utc)
    for c in rooms:
        c.war_room_url = war_room_url(integ.team_id if integ else None, c.slack_channel_id)
        made, last = c.slack_channel_created_at, integ.last_message_event_at if integ else None
        c.war_room_silent = bool(c.slack_listen and made and now - made > SILENT_AFTER and (last is None or last < made))


# Explicit comparisons, so each literal goes through the column's Enum type (stored as the member name).
_CASE_SEVERITY_RANK = sql_case(
    *[(Case.severity == sev, rank) for sev, rank in (
        (CaseSeverity.CRITICAL, 5), (CaseSeverity.HIGH, 4), (CaseSeverity.MEDIUM, 3),
        (CaseSeverity.LOW, 2), (CaseSeverity.INFO, 1))],
    else_=0)
# Case list orderings for GET /cases/ (``severity`` = most severe first).
CASE_SORTS = {
    "-created_at": Case.created_at.desc(), "created_at": Case.created_at.asc(),
    "-updated_at": Case.updated_at.desc().nulls_last(), "updated_at": Case.updated_at.asc().nulls_first(),
    "severity": _CASE_SEVERITY_RANK.desc(), "-severity": _CASE_SEVERITY_RANK.asc(),
    "-id": Case.id.desc(), "id": Case.id.asc(),
}
SLA_FILTERS = {"breached": {"breached"}, "at_risk": {"at_risk"}, "pressure": {"breached", "at_risk"}}


@router.get("/", response_model=List[case_schema.Case])
async def read_cases(
    response: Response,
    db: AsyncSession = Depends(deps.get_db),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    status: Optional[List[CaseStatus]] = Query(None, description="Repeat for several statuses."),
    severity: Optional[List[CaseSeverity]] = Query(None, description="Repeat for several severities."),
    owner: Optional[str] = Query(None, pattern=r"^(me|unassigned|\d{1,9})$", description="me, unassigned or a user id."),
    tag: Optional[str] = Query(None, max_length=200),
    q: Optional[str] = Query(None, max_length=200, description="Matches title, description, or the case id."),
    sla: Optional[str] = Query(None, pattern="^(breached|at_risk|pressure)$",
                               description="Overall SLA state; pressure = at risk or breached."),
    outcome: Optional[str] = Query(None, pattern=r"^[a-z_]{1,40}$", description="A closure outcome, or not_set."),
    source: Optional[str] = Query(None, max_length=100, description="How the case was found (its source)."),
    root_cause: Optional[str] = Query(None, max_length=64, description="A root cause, or not_set."),
    avoidable: Optional[str] = Query(None, pattern=r"^(yes|no|unknown|not_set)$"),
    created_from: Optional[datetime] = Query(None, description="Created at or after this instant."),
    created_before: Optional[datetime] = Query(None, description="Created before this instant."),
    sort: str = Query("-created_at", pattern="^-?(created_at|updated_at|severity|id)$"),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Retrieve cases scoped to tenant, optionally filtered and sorted.

    The body stays a bare list; the total number of matches (ignoring skip/limit) is in `X-Total-Count`.
    The list leaves `timeline_events` empty: the activity is on GET /cases/{id}.
    """
    conds = [Case.tenant_id == tenant_id]
    if status:
        conds.append(Case.status.in_(status))
    if severity:
        conds.append(Case.severity.in_(severity))
    if owner == "me":
        conds.append(Case.owner_id == current_user.id)
    elif owner == "unassigned":
        conds.append(Case.owner_id.is_(None))
    elif owner:
        conds.append(Case.owner_id == int(owner))
    if tag:
        conds.append(cast(Case.tags, JSONB).contains([tag]))
    if outcome:
        conds.append(Case.outcome.is_(None) if outcome == "not_set" else Case.outcome == outcome)
    if source:
        conds.append(func.lower(Case.source) == source.lower())  # integrations write "SIEM", the form "siem"
    for column, wanted in ((Case.root_cause, root_cause), (Case.avoidable, avoidable)):
        if wanted:
            conds.append(column.is_(None) if wanted == "not_set" else column == wanted)
    if created_from:
        conds.append(Case.created_at >= created_from)
    if created_before:
        conds.append(Case.created_at < created_before)
    term = (q or "").strip()
    if term:
        text_match = or_(Case.title.icontains(term, autoescape=True), Case.description.icontains(term, autoescape=True))
        digits = term.lstrip("#")
        conds.append(or_(text_match, Case.id == int(digits)) if digits.isdigit() and len(digits) < 10 else text_match)
    if sla:
        # SLA state is computed, not stored: evaluate it over the matching rows' clock columns only.
        policy_overrides = await load_policy_overrides(db, tenant_id)
        rows = (await db.execute(select(Case.id, Case.severity, Case.created_at, Case.acknowledged_at,
                                        Case.resolved_at).where(*conds))).all()
        wanted = SLA_FILTERS[sla]
        conds.append(Case.id.in_([r.id for r in rows
                                  if compute_sla_state(r, policy_overrides)["overall_status"] in wanted]))

    total = (await db.execute(select(func.count(Case.id)).where(*conds))).scalar_one()
    response.headers["X-Total-Count"] = str(total)
    result = await db.execute(
        select(Case)
        .where(*conds)
        .order_by(CASE_SORTS[sort], Case.id.desc())
        .offset(skip).limit(limit)
    )
    cases = result.scalars().all()
    for case in cases:  # not loaded for the list: an empty list keeps the response shape
        set_committed_value(case, "timeline_events", [])
    await _attach_sla(db, tenant_id, cases)
    return cases

@router.get("/tags", response_model=List[str])
async def read_tags(
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Retrieve all unique tags within the tenant."""
    result = await db.execute(
        select(Case.tags).where(Case.tenant_id == tenant_id)
    )
    all_tags = []
    for tags in result.scalars().all():
        if tags:
            all_tags.extend(tags)
    return list(set(all_tags))

@router.get("/closure-options")
async def closure_options(
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """The choices for a case's closure fields: fixed ones, and this organization's root-cause list."""
    return {"avoidable": list(AVOIDABLE), "root_causes": await case_service.root_causes(db, tenant_id)}


@router.put("/closure-options")
async def update_closure_options(
    body: case_schema.ClosureOptionsIn,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_admin),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Replace the organization's root-cause list (admins). Cases keep the root cause they already have."""
    tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalars().one()
    before = await case_service.root_causes(db, tenant_id)
    tenant.root_causes = body.root_causes
    await create_audit_log(db=db, entity_type="tenant", entity_id=tenant_id, action="root_causes_updated",
                           tenant_id=tenant_id, user_id=current_user.id,
                           changes={"root_causes": {"from": before, "to": body.root_causes}})
    await db.commit()
    return {"avoidable": list(AVOIDABLE), "root_causes": body.root_causes}


class ChecklistsIn(BaseModel):
    text: Optional[str] = Field(None, max_length=checklists.MAX_CHARS)  # null or empty = back to the built-in lists


def _checklists_out(lists: list, text: Optional[str]) -> dict:
    return {"types": [{"key": c["key"], "name": c["name"], "questions": c["questions"]} for c in lists],
            "text": text or checklists.BUILTIN_TEXT, "custom": bool(text)}


@router.get("/checklists")
async def read_checklists(
    case_id: Optional[int] = Query(None, description="Also say which checklist fits this case."),
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """The organization's investigation checklists (its own, or the built-in ones), as lists and as editable text."""
    text = (await db.execute(select(Tenant.checklists).where(Tenant.id == tenant_id))).scalar()
    lists = await checklists.for_tenant(db, tenant_id)
    out = _checklists_out(lists, text)
    if case_id is not None:
        case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))).scalars().first()
        if case is None:
            raise HTTPException(status_code=404, detail="Case not found")
        fit = checklists.match(lists, case.title or "", case.description or "", case.tags or [])
        out["suggested"] = fit["key"] if fit else None
    return out


@router.put("/checklists")
async def update_checklists(
    body: ChecklistsIn,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.require_admin),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Replace the organization's checklists (admins). Empty text restores the built-in ones."""
    text = (body.text or "").strip() or None
    try:
        lists = checklists.parse(text) if text else checklists.BUILTIN
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalars().one()
    before, tenant.checklists = tenant.checklists, text
    await create_audit_log(db=db, entity_type="tenant", entity_id=tenant_id, action="checklists_updated",
                           tenant_id=tenant_id, user_id=current_user.id,
                           changes={"checklists": {"from": before, "to": text}})
    await db.commit()
    return _checklists_out(lists, text)


@router.post("/", response_model=case_schema.Case)
async def create_case(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_in: case_schema.CaseCreate,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Create new case."""
    if case_in.owner_id not in (None, current_user.id) and case_in.owner_id not in await task_service.assignable_ids(
            db, tenant_id):
        raise HTTPException(status_code=422, detail="Owner must be an active analyst or admin of this tenant")
    # create_case_record refuses status=closed (a new case has no outcome/closing note): 422
    case, triage_id = await create_case_record(
        db, tenant_id=tenant_id, data=case_in.model_dump(), user_id=current_user.id,
    )
    await db.commit()

    # Kick off AI triage in the background; never blocks case creation.
    run_case_triage_task.delay(triage_id)
    emit_event(tenant_id, "case.created", case_id=case.id)

    # Re-load with eager relationships to avoid async lazy-load errors
    result = await db.execute(
        select(Case)
        .options(selectinload(Case.timeline_events).selectinload(TimelineEvent.user))
        .where(Case.id == case.id)
    )
    case = result.scalars().first()
    await _attach_sla(db, tenant_id, [case])

    return case

async def _follow_case(db, case_id: int, tenant_id: int) -> Case:
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))).scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.get("/{case_id}/follow")
async def get_follow(
    case_id: int,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    case = await _follow_case(db, case_id, tenant_id)
    # The case owner is an implicit follower for notifications.
    following = case.owner_id == current_user.id or await notif_service.is_following(db, case.id, current_user.id)
    return {"following": bool(following)}


@router.put("/{case_id}/follow", status_code=204)
async def put_follow(
    case_id: int,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Response:
    case = await _follow_case(db, case_id, tenant_id)
    await notif_service.follow(db, case, current_user.id)
    await db.commit()
    return Response(status_code=204)


@router.delete("/{case_id}/follow", status_code=204)
async def delete_follow(
    case_id: int,
    db: AsyncSession = Depends(deps.get_db),
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Response:
    case = await _follow_case(db, case_id, tenant_id)
    await notif_service.unfollow(db, case, current_user.id)  # owner stays implicitly followed
    await db.commit()
    return Response(status_code=204)


@router.get("/{case_id}", response_model=case_schema.Case, dependencies=[audit_read("case.view")])
async def read_case(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    current_user: User = Depends(deps.get_current_active_user),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Get case by ID (tenant-scoped)."""
    result = await db.execute(
        select(Case)
        .options(selectinload(Case.timeline_events).selectinload(TimelineEvent.user))
        .where(Case.id == case_id, Case.tenant_id == tenant_id)
    )
    case = result.scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    await _attach_sla(db, tenant_id, [case])
    case.milestones = await case_milestones(db, case)
    if case.owner_id:  # only a member of this tenant (or the caller) is named; never a foreign account
        owner = (await db.execute(select(User).outerjoin(TenantMembership, (TenantMembership.user_id == User.id)
                                                        & (TenantMembership.tenant_id == tenant_id))
                                  .where(User.id == case.owner_id,
                                         (TenantMembership.id.isnot(None)) | (User.id == current_user.id))
                                  )).scalars().first()
        case.owner_name = (owner.full_name or owner.email) if owner else None
    return case

@router.put("/{case_id}/milestones")
async def update_milestones(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    body: case_schema.MilestonesIn,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Declare or clear incident milestones (shared by the glance and the report)."""
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id)
                             .with_for_update())).scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    try:
        ms = await set_milestones(db, case, body.model_dump(exclude_unset=True), current_user.id)
    except MilestoneConflict as e:
        await db.rollback()
        raise HTTPException(status_code=422, detail=str(e))
    await db.commit()
    return ms


@router.get("/{case_id}/delete-preview")
async def case_delete_preview(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    current_user: User = Depends(deps.require_admin),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """What deleting the case removes, keeps and can't undo (admins only)."""
    return await case_delete.delete_preview(db, await _tenant_case(db, tenant_id, case_id))


@router.delete("/{case_id}", status_code=204)
async def delete_case(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    confirm: int = Query(..., description="The case id again: guards against deleting the wrong case"),
    current_user: User = Depends(deps.require_admin),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Response:
    """Permanently delete a case (admins only). Alerts return to the queue; artifacts and IOCs stay in the tenant."""
    if confirm != case_id:
        raise HTTPException(status_code=422, detail="confirm must repeat the case id")
    keys = await case_delete.delete_case(db, await _tenant_case(db, tenant_id, case_id), current_user.id)
    await db.commit()
    await case_delete.remove_evidence(keys)
    return Response(status_code=204)


@router.put("/{case_id}", response_model=case_schema.Case)
async def update_case(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    case_in: case_schema.CaseUpdate,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Update a case (tenant-scoped)."""
    result = await db.execute(  # row lock: the guards below and apply_case_update see the committed state
        select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id).with_for_update()
    )
    case = result.scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    update_data = case_in.model_dump(exclude_unset=True)
    reason = (update_data.pop("reason", None) or "").strip() or None  # not a column
    # require_analyst_or_above already guarantees analyst+; resolve the exact role only where it matters.
    role = (resolve_active_role(current_user.is_super_admin, getattr(current_user, "_active_tenant_id", None),
                                current_user.memberships) if "guest_summary" in update_data else "analyst")
    await check_case_update(db, case=case, data=update_data, tenant_id=tenant_id, role=role)

    changes = await apply_case_update(
        db, case=case, update_data=update_data, user_id=current_user.id, reason=reason,
    )

    await db.commit()
    if changes:
        emit_event(tenant_id, "case.updated", case_id=case.id, changes=changes)

    # Re-load with eager relationships
    result = await db.execute(
        select(Case)
        .options(selectinload(Case.timeline_events).selectinload(TimelineEvent.user))
        .where(Case.id == case.id)
    )
    case = result.scalars().first()
    await _attach_sla(db, tenant_id, [case])

    return case


# ── Slack war room ───────────────────────────────────────────────

class WarRoomOpen(BaseModel):
    name: Optional[str] = None
    listen: bool = True


class WarRoomListen(BaseModel):
    listen: bool


async def _war_room_body(db, tenant_id: int, case: Case) -> dict:
    integ = (await db.execute(select(SlackIntegration).where(SlackIntegration.tenant_id == tenant_id))).scalars().first()
    return {"channel_id": case.slack_channel_id, "channel_name": case.slack_channel_name,
            "listen": bool(case.slack_listen),
            "url": war_room_url(integ.team_id if integ else None, case.slack_channel_id)}


async def _tenant_case(db, tenant_id: int, case_id: int) -> Case:
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))).scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


_WAR_ROOM_ERRORS = {
    "missing_scope": ("The Slack app is missing a scope needed for war rooms (groups:write to create and invite to "
                      "private channels). Add the scopes from the current app manifest and reinstall the app to "
                      "the workspace."),
    "not_in_channel": "The Slack bot is not in the channel. Invite the bot to the channel and try again.",
    "restricted_action": ("Your Slack workspace settings do not allow the bot to create channels or invite people. "
                          "Ask a workspace admin to allow it, then try again."),
}


@router.post("/{case_id}/war-room")
async def open_case_war_room(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    body: WarRoomOpen,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Open a private Slack channel for the case, optionally with SOC-bot listening."""
    from app.services.slack_bot import open_war_room
    case = await _tenant_case(db, tenant_id, case_id)
    if case.slack_channel_id:
        raise HTTPException(status_code=409, detail="This case already has a war room")
    try:
        await open_war_room(db, tenant_id, case, current_user, None, name=body.name, listen=body.listen)
    except SlackError as e:
        await db.rollback()
        detail = _WAR_ROOM_ERRORS.get(e.code or "") or str(e) or e.code or "Slack error"
        raise HTTPException(status_code=400, detail=detail)
    await create_audit_log(db, "case", case.id, "war_room_opened", tenant_id, user_id=current_user.id,
                           changes={"channel": case.slack_channel_name, "listen": bool(case.slack_listen)})
    await db.commit()
    return await _war_room_body(db, tenant_id, case)


@router.patch("/{case_id}/war-room")
async def set_war_room_listen(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    body: WarRoomListen,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    case = await _tenant_case(db, tenant_id, case_id)
    if not case.slack_channel_id:
        raise HTTPException(status_code=409, detail="This case has no war room")
    old = bool(case.slack_listen)
    if old != body.listen:
        case.slack_listen = body.listen
        await create_audit_log(db, "case", case.id, "war_room_listen_changed", tenant_id, user_id=current_user.id,
                               changes={"listen": {"old": old, "new": body.listen}})
        await db.commit()
    return await _war_room_body(db, tenant_id, case)


# ── Timeline Events CRUD ──────────────────────────────────────────


@router.post("/{case_id}/timeline", response_model=case_schema.TimelineEvent)
async def create_timeline_event(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    event_in: case_schema.TimelineEventCreate,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Add a timeline event to a case."""
    result = await db.execute(
        select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id)
    )
    case = result.scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    event = await add_timeline_note(
        db, case=case, user_id=current_user.id, **event_in.model_dump(),
    )

    event_id = event.id
    await db.commit()

    # Re-load with user to avoid lazy-load errors
    result = await db.execute(
        select(TimelineEvent)
        .options(selectinload(TimelineEvent.user))
        .where(TimelineEvent.id == event_id)
    )
    return result.scalars().first()


@router.put("/{case_id}/timeline/{event_id}", response_model=case_schema.TimelineEvent)
async def update_timeline_event(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    event_id: int,
    event_in: case_schema.TimelineEventUpdate,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Update a timeline event."""
    result = await db.execute(
        select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id)
    )
    case = result.scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    result = await db.execute(
        select(TimelineEvent).where(
            TimelineEvent.id == event_id,
            TimelineEvent.case_id == case_id,
        )
    )
    event = result.scalars().first()
    if not event:
        raise HTTPException(status_code=404, detail="Timeline event not found")

    role = resolve_active_role(current_user.is_super_admin, getattr(current_user, "_active_tenant_id", None),
                               current_user.memberships)
    if not (role in ("admin", "super_admin") or (role == "analyst" and event.user_id == current_user.id)):
        raise HTTPException(status_code=403, detail="Only the author or an admin can edit this entry")

    check_version(event_in, event.updated_at)
    await edit_timeline_note(db, case=case, event=event,
                             update_data=event_in.model_dump(exclude_unset=True, exclude={"base_updated_at"}),
                             user_id=current_user.id)
    event.updated_at = datetime.now(timezone.utc)

    await db.commit()

    # Re-load with user
    result = await db.execute(
        select(TimelineEvent)
        .options(selectinload(TimelineEvent.user))
        .where(TimelineEvent.id == event_id)
    )
    return result.scalars().first()


@router.patch("/{case_id}/timeline/{event_id}/pin", response_model=case_schema.TimelineEvent)
async def pin_timeline_event(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    event_id: int,
    body: case_schema.PinIn,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Pin or unpin an activity entry on the incident glance."""
    ev = (await db.execute(select(TimelineEvent).options(selectinload(TimelineEvent.user))
                           .join(Case, Case.id == TimelineEvent.case_id)
                           .where(TimelineEvent.id == event_id, TimelineEvent.case_id == case_id,
                                  Case.tenant_id == tenant_id))).scalars().first()
    if not ev:
        raise HTTPException(status_code=404, detail="Timeline event not found")
    if ev.pinned != body.pinned:
        ev.pinned = body.pinned
        await create_audit_log(db=db, entity_type="timeline_event", entity_id=ev.id,
                               action="timeline_pinned" if body.pinned else "timeline_unpinned",
                               tenant_id=tenant_id, user_id=current_user.id, changes={"case_id": case_id})
        await db.commit()
        await db.refresh(ev, ["updated_at"])  # onupdate=now() is server-side; reload before serializing
    return ev


@router.delete("/{case_id}/timeline/{event_id}")
async def delete_timeline_event(
    *,
    db: AsyncSession = Depends(deps.get_db),
    case_id: int,
    event_id: int,
    current_user: User = Depends(deps.require_analyst_or_above),
    tenant_id: int = Depends(deps.get_effective_tenant_id),
) -> Any:
    """Delete a timeline event."""
    result = await db.execute(
        select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id)
    )
    case = result.scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    result = await db.execute(
        select(TimelineEvent).where(
            TimelineEvent.id == event_id,
            TimelineEvent.case_id == case_id,
        )
    )
    event = result.scalars().first()
    if not event:
        raise HTTPException(status_code=404, detail="Timeline event not found")

    role = resolve_active_role(current_user.is_super_admin, getattr(current_user, "_active_tenant_id", None),
                               current_user.memberships)
    if not (role in ("admin", "super_admin") or (role == "analyst" and event.user_id == current_user.id)):
        raise HTTPException(status_code=403, detail="Only the author or an admin can delete this entry")

    was_status = event.event_type == "status_change"
    await delete_timeline_note(db, case=case, event=event, user_id=current_user.id)
    if was_status:  # same effect as deleting it from the glance's status history
        await status_history.resync_resolved_at(db, case)
    await db.commit()
    return {"ok": True}


async def _status_entry(db: AsyncSession, case_id: int, event_id: int, tenant_id: int, current_user: User):
    """The case and one of its status_change entries, if the caller is an admin or the analyst who made the change
    (the activity-entry rule; an MCP change belongs to the user the client acted for)."""
    case = (await db.execute(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))).scalars().first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    event = (await db.execute(select(TimelineEvent).where(
        TimelineEvent.id == event_id, TimelineEvent.case_id == case_id,
        TimelineEvent.event_type == "status_change"))).scalars().first()
    if not event:
        raise HTTPException(status_code=404, detail="Status change not found")
    role = resolve_active_role(current_user.is_super_admin, getattr(current_user, "_active_tenant_id", None),
                               current_user.memberships)
    if not (role in ("admin", "super_admin") or (role == "analyst" and event.user_id == current_user.id)):
        raise HTTPException(status_code=403, detail="Only the person who made this change or an admin can correct it")
    return case, event


@router.put("/{case_id}/status-history/{event_id}")
async def correct_status_change(*, db: AsyncSession = Depends(deps.get_db), case_id: int, event_id: int,
                                body: case_schema.StatusChangeFix,
                                current_user: User = Depends(deps.require_analyst_or_above),
                                tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """Correct when a status change happened and what it changed from/to. The case's current status is unchanged."""
    case, event = await _status_entry(db, case_id, event_id, tenant_id, current_user)
    uid = current_user.id
    resolved = await status_history.correct(db, case=case, event=event, at=body.at, from_status=body.from_status,
                                            to_status=body.to_status, user_id=uid)
    await db.commit()
    return {"ok": True, "resolved_at": resolved}


@router.delete("/{case_id}/status-history/{event_id}")
async def delete_status_change(*, db: AsyncSession = Depends(deps.get_db), case_id: int, event_id: int,
                               current_user: User = Depends(deps.require_analyst_or_above),
                               tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """Delete a status change made by mistake. The case's current status is unchanged."""
    case, event = await _status_entry(db, case_id, event_id, tenant_id, current_user)
    uid = current_user.id
    resolved = await status_history.remove(db, case=case, event=event, user_id=uid)
    await db.commit()
    return {"ok": True, "resolved_at": resolved}
