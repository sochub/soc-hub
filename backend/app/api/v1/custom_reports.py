"""Reports: saved reports built from widgets (app/services/report_widgets.py), their data and their PDF.

Everyone in the organization reads reports; admins create, change and delete them."""
from datetime import date, datetime, timedelta, timezone
from typing import Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.api.v1.stats import _leadership_period
from app.audit.context import audit_read
from app.models.custom_report import CustomReport
from app.models.user import User
from app.services import attack_rollup, leadership_report, report_widgets
from app.utils.audit import create_audit_log

router = APIRouter()
PERIODS = ("last_month", "this_month", "last_quarter", "this_quarter", "last_7_days", "last_30_days", "custom")
_METRIC = (r"^(closed|contained|recovered|proactive|false_positive|with_outcome|sla_met|sla_breached"
           r"|avoidable:(yes|no|unknown|not_set)|(root_cause|source):.{1,80}|attack:[A-Za-z0-9_./]{1,60})$")


class ReportIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    widgets: List[dict] = Field(default_factory=list)
    period: str = Field("last_month", pattern="^(" + "|".join(PERIODS) + ")$")
    template: Optional[str] = Field(None, description="Start from a built-in template instead of `widgets`.")


class DataIn(BaseModel):
    widgets: List[dict]
    start: Optional[date] = None
    end: Optional[date] = None


def _out(r: CustomReport) -> dict:
    return {"id": r.id, "name": r.name, "description": r.description, "widgets": r.widgets, "period": r.period,
            "created_by": r.created_by, "created_at": r.created_at, "updated_at": r.updated_at}


def _clean(widgets) -> list:
    try:
        return report_widgets.clean(widgets)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from None


async def _get(db: AsyncSession, report_id: int, tenant_id: int) -> CustomReport:
    r = (await db.execute(select(CustomReport).where(
        CustomReport.id == report_id, CustomReport.tenant_id == tenant_id))).scalars().first()
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    return r


async def _data(db: AsyncSession, tenant_id: int, widgets: list, start: Optional[date], end: Optional[date]) -> dict:
    start, end, lo, hi = _leadership_period(start, end)
    days = (end - start).days + 1
    return {"start": start.isoformat(), "end": end.isoformat(),
            "previous_start": (start - timedelta(days=days)).isoformat(),
            "previous_end": (start - timedelta(days=1)).isoformat(),
            "data": await report_widgets.data_for(db, tenant_id, lo, hi, widgets)}


@router.get("/widgets")
async def widgets(current_user: User = Depends(deps.get_current_active_user)) -> Any:
    """The widgets a report can be built from, with their options, and the built-in templates."""
    return {"widgets": report_widgets.catalog(),
            "templates": [{"key": k, "name": n, "description": d} for k, (n, d, _) in report_widgets.TEMPLATES.items()]}


@router.get("/")
async def list_reports(db: AsyncSession = Depends(deps.get_db),
                       current_user: User = Depends(deps.get_current_active_user),
                       tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    rows = (await db.execute(select(CustomReport).where(CustomReport.tenant_id == tenant_id)
                             .order_by(CustomReport.name, CustomReport.id))).scalars().all()
    return [{**_out(r), "widgets": len(r.widgets or [])} for r in rows]


@router.post("/", status_code=201)
async def create_report(body: ReportIn, db: AsyncSession = Depends(deps.get_db),
                        admin: User = Depends(deps.require_admin),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    if body.template is not None:
        if body.template not in report_widgets.TEMPLATES:
            raise HTTPException(status_code=422, detail="Unknown template")
        base = report_widgets.from_template(body.template)
        widgets_, description = base["widgets"], body.description or base["description"]
    else:
        widgets_, description = _clean(body.widgets), body.description
    r = CustomReport(tenant_id=tenant_id, name=body.name.strip(), description=description, widgets=widgets_,
                     period=body.period, created_by=admin.id)
    db.add(r)
    await db.flush()
    await create_audit_log(db=db, entity_type="report", entity_id=r.id, action="report_created", tenant_id=tenant_id,
                           user_id=admin.id, changes={"name": r.name, "widgets": len(widgets_)})
    await db.commit()
    await db.refresh(r)
    return _out(r)


@router.post("/data")
async def report_data(body: DataIn, db: AsyncSession = Depends(deps.get_db),
                      current_user: User = Depends(deps.get_current_active_user),
                      tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """The data of a set of widgets for a period (inclusive UTC dates; default: the previous calendar month), each
    with the period of the same length before it. Used by a saved report and by one still being edited."""
    return await _data(db, tenant_id, _clean(body.widgets), body.start, body.end)


@router.get("/cases")
async def cases_behind(metric: str = Query(..., max_length=100, pattern=_METRIC),
                       start: Optional[date] = None, end: Optional[date] = None,
                       db: AsyncSession = Depends(deps.get_db),
                       current_user: User = Depends(deps.get_current_active_user),
                       tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    """The cases behind one number of a report."""
    _, _, lo, hi = _leadership_period(start, end)
    if metric.startswith("attack:"):
        ids = await attack_rollup.case_ids(db, tenant_id, lo, hi, metric)
        return {"cases": await leadership_report.list_cases(db, tenant_id, ids)}
    return {"cases": await leadership_report.cases_behind(db, tenant_id, lo, hi, metric)}


@router.get("/{report_id}", dependencies=[audit_read("report.view")])
async def get_report(report_id: int, db: AsyncSession = Depends(deps.get_db),
                     current_user: User = Depends(deps.get_current_active_user),
                     tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    return _out(await _get(db, report_id, tenant_id))


@router.put("/{report_id}")
async def update_report(report_id: int, body: ReportIn, db: AsyncSession = Depends(deps.get_db),
                        admin: User = Depends(deps.require_admin),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Any:
    r = await _get(db, report_id, tenant_id)
    r.name, r.description, r.widgets, r.period = body.name.strip(), body.description, _clean(body.widgets), body.period
    await create_audit_log(db=db, entity_type="report", entity_id=r.id, action="report_updated", tenant_id=tenant_id,
                           user_id=admin.id, changes={"name": r.name, "widgets": len(r.widgets)})
    await db.commit()
    await db.refresh(r)
    return _out(r)


@router.delete("/{report_id}", status_code=204)
async def delete_report(report_id: int, db: AsyncSession = Depends(deps.get_db),
                        admin: User = Depends(deps.require_admin),
                        tenant_id: int = Depends(deps.get_effective_tenant_id)) -> None:
    r = await _get(db, report_id, tenant_id)
    await create_audit_log(db=db, entity_type="report", entity_id=r.id, action="report_deleted", tenant_id=tenant_id,
                           user_id=admin.id, changes={"name": r.name})
    await db.delete(r)
    await db.commit()


@router.get("/{report_id}/pdf", dependencies=[audit_read("report.export")])
async def report_pdf(report_id: int, start: Optional[date] = None, end: Optional[date] = None,
                     db: AsyncSession = Depends(deps.get_db),
                     current_user: User = Depends(deps.get_current_active_user),
                     tenant_id: int = Depends(deps.get_effective_tenant_id)) -> Response:
    """The report as a PDF, with the organization's report branding."""
    from app.models.tenant import Tenant
    from app.reports import branding
    from app.reports.pdf import RenderTimeout, render_custom_report_pdf, render_pdf_async
    r = await _get(db, report_id, tenant_id)
    data = await _data(db, tenant_id, r.widgets or [], start, end)
    tenant = await db.get(Tenant, tenant_id)
    data.update(name=r.name, description=r.description or "", widgets=r.widgets or [],
                titles={k: v["title"] for k, v in report_widgets.CATALOG.items()},
                branding={**branding.for_report(tenant), "logo": branding.logo_data_uri(tenant)},
                generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    name = "".join(c if c.isalnum() else "-" for c in r.name.lower()).strip("-")[:60] or "report"
    await db.commit()  # release the connection while rendering
    try:
        body = await render_pdf_async(data, render_custom_report_pdf)
    except RenderTimeout:
        raise HTTPException(status_code=503, detail="The report took too long to render. Try again.") from None
    return Response(content=body, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}-{data["start"]}-to-{data["end"]}.pdf"',
        "Cache-Control": "no-store"})
