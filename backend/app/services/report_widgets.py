"""Widgets of the Reports section: the catalog people build reports from, and the data behind each widget.

A report is a list of widgets ({"id", "type", "width", "config"}). `data_for` answers every widget of a report for
one period, each in one of a few shapes the screen and the PDF both know how to draw:

  number  {"value", "previous", "format": count|percent|duration, "better": up|down|None, "note", "metric"}
  bars    {"rows": [{"label", "value"}], "style": bar|pie}
  series  {"labels": [...], "series": [{"name", "values": [...]}], "format"}
  table   {"columns": [...], "rows": [[...]], "case_ids": [id|None], "metrics": [key|None]}
  matrix  {"columns": [{"id", "name", "cases", "events", "briefs", "metric", "techniques": [{"id", "name", "cases",
          "briefs", "metric"}]}], "briefs_matched"}: the ATT&CK tactics in kill-chain order
  static  heading, text and divider carry their content in the config

`metric` is a key of the leadership report (app/services/leadership_report.py): the cases behind that number.
Custom chart and custom table read only allowlisted columns of cases and alerts of the organization: the config
never reaches SQL as text.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import CASE_OUTCOMES, Alert, Case, CaseSeverity, CaseStatus
from app.reports.milestones import fmt_duration
from app.services import alert_dashboard, attack_rollup, leadership_report

MAX_WIDGETS = 40
MAX_TEXT = 5000
OPEN = [CaseStatus.NEW, CaseStatus.OPEN, CaseStatus.IN_PROGRESS, CaseStatus.PENDING]
_AGING = (("under 1 day", 1), ("1 to 3 days", 3), ("3 to 7 days", 7), ("7 to 30 days", 30), ("over 30 days", None))
_SEVERITIES = ("critical", "high", "medium", "low", "info")

CASE_GROUPS = {"status": Case.status, "severity": Case.severity, "source": Case.source, "outcome": Case.outcome,
               "root_cause": Case.root_cause, "avoidable": Case.avoidable}
ALERT_GROUPS = {"status": Alert.status, "severity": Alert.severity, "source": Alert.source, "device": Alert.device,
                "title": Alert.title}
TIME_GROUPS = ("day", "week", "month")
CASE_COLUMNS = {"id": Case.id, "title": Case.title, "status": Case.status, "severity": Case.severity,
                "source": Case.source, "outcome": Case.outcome, "root_cause": Case.root_cause,
                "avoidable": Case.avoidable, "created_at": Case.created_at, "resolved_at": Case.resolved_at}
ALERT_COLUMNS = {"id": Alert.id, "title": Alert.title, "status": Alert.status, "severity": Alert.severity,
                 "source": Alert.source, "device": Alert.device, "created_at": Alert.created_at}
TREND_METRICS = {
    "closed": ("Cases closed", "count", None), "created": ("Cases opened", "count", None),
    "alerts": ("Alerts received", "count", None),
    "time_to_contain": ("Detected to contained", "duration", "down"),
    "time_to_recover": ("Detected to recovered", "duration", "down"),
    "avoidable": ("Avoidable", "percent", "down"), "proactive": ("Found proactively", "percent", "up"),
    "false_positive": ("False positives", "percent", "down"), "sla": ("SLA met", "percent", "up"),
}


def _v(x):
    x = getattr(x, "value", x)
    return x.isoformat() if isinstance(x, datetime) else x


def _label(x) -> str:
    x = _v(x)
    return "Not set" if x is None or x == "" else str(x).replace("_", " ")


class Context:
    """One request: the period, and the shared computations several widgets read (each done at most once)."""

    def __init__(self, db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime):
        self.db, self.tenant_id, self.lo, self.hi = db, tenant_id, lo, hi
        self.plo = lo - (hi - lo)
        self._cache: Dict[str, Any] = {}

    async def once(self, key: str, make: Callable):
        if key not in self._cache:
            self._cache[key] = await make()
        return self._cache[key]

    async def leadership(self) -> dict:
        return await self.once("lead", lambda: leadership_report.report(self.db, self.tenant_id, self.lo, self.hi))

    async def alerts(self) -> dict:
        return await self.once("alerts", lambda: alert_dashboard.dashboard(self.db, self.tenant_id, self.lo, self.hi))

    async def attack(self) -> dict:
        return await self.once("attack", lambda: attack_rollup.rollup(self.db, self.tenant_id, self.lo, self.hi))

    async def count(self, model, col, lo: datetime, hi: datetime, *where) -> int:
        return (await self.db.execute(select(func.count()).select_from(model).where(
            model.tenant_id == self.tenant_id, col >= lo, col < hi, *where))).scalar_one()

    @property
    def unit(self) -> str:
        days = (self.hi - self.lo).days
        return "day" if days <= 62 else "week" if days <= 370 else "month"


def _number(value, previous, fmt="count", better=None, note="", metric=None) -> dict:
    return {"kind": "number", "value": value, "previous": previous, "format": fmt, "better": better, "note": note,
            "metric": metric}


def _lead_number(key: str, field: str, fmt: str, better: str, metric: Optional[str], note: Callable[[dict], str]):
    async def fn(ctx: Context, cfg: dict) -> dict:
        r = await ctx.leadership()
        return _number(r[key][field], r[key]["previous"], fmt, better, note(r), metric)
    return fn


def _case_count(col, better=None):
    async def fn(ctx: Context, cfg: dict) -> dict:
        return _number(await ctx.count(Case, col, ctx.lo, ctx.hi), await ctx.count(Case, col, ctx.plo, ctx.lo),
                       "count", better)
    return fn


def _case_median(begin, finish):
    async def fn(ctx: Context, cfg: dict) -> dict:
        async def median(lo, hi):
            v = (await ctx.db.execute(select(func.percentile_cont(0.5).within_group(
                func.extract("epoch", finish - begin) / 60)).where(
                Case.tenant_id == ctx.tenant_id, begin.isnot(None), finish >= lo, finish < hi))).scalar()
            return round(float(v), 1) if v is not None else None
        return _number(await median(ctx.lo, ctx.hi), await median(ctx.plo, ctx.lo), "duration", "down")
    return fn


async def _open_backlog(ctx: Context, cfg: dict) -> dict:
    n = (await ctx.db.execute(select(func.count(Case.id)).where(
        Case.tenant_id == ctx.tenant_id, Case.status.in_(OPEN)))).scalar_one()
    return _number(n, None, note="Open right now, whatever the period")


async def _alerts_received(ctx: Context, cfg: dict) -> dict:
    c = (await ctx.alerts())["counters"]
    return _number(c["total"], c["previous_total"], note=f"{c['pending']} still pending")


def _trunc(unit: str, col):
    return func.date_trunc(unit, func.timezone("UTC", col))


def _buckets(lo: datetime, hi: datetime, unit: str) -> List[datetime]:
    at = lo.replace(hour=0, minute=0, second=0, microsecond=0)
    if unit == "week":
        at -= timedelta(days=at.weekday())
    elif unit == "month":
        at = at.replace(day=1)
    out = []
    while at < hi:
        out.append(at)
        at = (at.replace(day=28) + timedelta(days=4)).replace(day=1) if unit == "month" else \
            at + timedelta(days=7 if unit == "week" else 1)
    return out


async def _by_time(ctx: Context, model, col, unit: str, *where) -> Dict[datetime, int]:
    key = _trunc(unit, col)
    rows = await ctx.db.execute(select(key, func.count()).where(
        model.tenant_id == ctx.tenant_id, col >= ctx.lo, col < ctx.hi, *where).group_by(key))
    return {t.replace(tzinfo=timezone.utc): n for t, n in rows}


def _day(t: datetime) -> str:
    return t.strftime("%Y-%m-%d")


async def _cases_over_time(ctx: Context, cfg: dict) -> dict:
    unit = ctx.unit
    created = await _by_time(ctx, Case, Case.created_at, unit)
    closed = await _by_time(ctx, Case, Case.resolved_at, unit)
    at = _buckets(ctx.lo, ctx.hi, unit)
    return {"kind": "series", "labels": [_day(t) for t in at], "format": "count", "unit": unit,
            "series": [{"name": "Opened", "values": [created.get(t, 0) for t in at]},
                       {"name": "Closed", "values": [closed.get(t, 0) for t in at]}]}


async def _alerts_over_time(ctx: Context, cfg: dict) -> dict:
    unit = ctx.unit
    got = await _by_time(ctx, Alert, Alert.created_at, unit)
    at = _buckets(ctx.lo, ctx.hi, unit)
    return {"kind": "series", "labels": [_day(t) for t in at], "format": "count", "unit": unit,
            "series": [{"name": "Alerts", "values": [got.get(t, 0) for t in at]}]}


async def _grouped(ctx: Context, model, col, date_col, order: Optional[tuple] = None, limit: int = 12, *where) -> list:
    rows = (await ctx.db.execute(select(col, func.count()).where(
        model.tenant_id == ctx.tenant_id, date_col >= ctx.lo, date_col < ctx.hi, *where)
        .group_by(col).order_by(func.count().desc()).limit(limit))).all()
    out = [{"label": _label(k), "value": n} for k, n in rows]
    if order:
        out.sort(key=lambda r: order.index(r["label"]) if r["label"] in order else len(order))
    return out


def _bars(model, col, date_col, order=None, style="bar"):
    async def fn(ctx: Context, cfg: dict) -> dict:
        return {"kind": "bars", "style": style, "rows": await _grouped(ctx, model, col, date_col, order)}
    return fn


async def _backlog_by_age(ctx: Context, cfg: dict) -> dict:
    now = datetime.now(timezone.utc)
    created = (await ctx.db.execute(select(Case.created_at).where(
        Case.tenant_id == ctx.tenant_id, Case.status.in_(OPEN)))).scalars().all()
    counts = {label: 0 for label, _ in _AGING}
    for c in created:
        days = (now - c).total_seconds() / 86400
        counts[next(label for label, limit in _AGING if limit is None or days < limit)] += 1
    return {"kind": "bars", "style": "bar", "rows": [{"label": k, "value": v} for k, v in counts.items()],
            "note": "Open cases right now, whatever the period"}


async def _root_causes(ctx: Context, cfg: dict) -> dict:
    r = await ctx.leadership()
    return {"kind": "table", "columns": ["Root cause", "Cases", ""],
            "rows": [[c["name"], c["cases"], " ".join(filter(None, [
                "repeat" if c["repeat"] else "", "also in the period before" if c["also_previous_period"] else ""]))]
                for c in r["root_causes"]],
            "metrics": [f"root_cause:{c['name']}" for c in r["root_causes"]],
            "note": f"{r['root_cause_not_set']} closed cases have no root cause" if r["root_cause_not_set"] else ""}


async def _found_by(ctx: Context, cfg: dict) -> dict:
    r = await ctx.leadership()
    return {"kind": "table", "columns": ["Found by", "Cases", ""],
            "rows": [[_label(s["source"]), s["cases"], "proactive" if s["proactive"] else ""] for s in r["found_by"]],
            "metrics": [f"source:{s['source']}" for s in r["found_by"]]}


def _attack_note(r: dict) -> str:
    return attack_rollup.NOTE + ("" if r["briefs_matched"] else " Matching briefs with your observables is off.")


async def _attack_matrix(ctx: Context, cfg: dict) -> dict:
    r = await ctx.attack()
    return {"kind": "matrix", "columns": r["tactics"], "briefs_matched": r["briefs_matched"], "note": _attack_note(r)}


async def _attack_techniques(ctx: Context, cfg: dict) -> dict:
    r = await ctx.attack()
    names = {key: name for key, name, _ in attack_rollup.TACTICS}
    rows = r["techniques"][:25]
    return {"kind": "table",
            "columns": ["Technique", "Tactic", "Cases", "Median to contain", "Avoidable", "Matched briefs"],
            "rows": [[f"{t['id']} {t['name']}".strip(), names.get(t["tactic"], ""), t["cases"],
                      fmt_duration(int(t["contain_minutes"] * 60)) if t["contain_minutes"] is not None else None,
                      "yes" if t["avoidable"] else "", t["briefs"]] for t in rows],
            "metrics": [t["metric"] if t["cases"] else None for t in rows], "note": _attack_note(r)}


def _alert_table(key: str, columns: List[str], cells: Callable[[dict], list]):
    async def fn(ctx: Context, cfg: dict) -> dict:
        return {"kind": "table", "columns": columns, "rows": [cells(r) for r in (await ctx.alerts())[key]]}
    return fn


async def _trend(ctx: Context, cfg: dict) -> dict:
    metric = cfg.get("metric") if cfg.get("metric") in TREND_METRICS else "closed"
    try:
        n = min(max(int(cfg.get("periods") or 6), 2), 12)
    except (TypeError, ValueError):
        n = 6
    name, fmt, better = TREND_METRICS[metric]
    span = ctx.hi - ctx.lo
    first = ctx.lo - span * (n - 1)
    spans = [(first + span * i, first + span * (i + 1)) for i in range(n)]
    if metric == "created":
        values = [await ctx.count(Case, Case.created_at, a, b) for a, b in spans]
    elif metric == "alerts":
        values = [await ctx.count(Alert, Alert.created_at, a, b) for a, b in spans]
    else:
        periods = await leadership_report.trend(ctx.db, ctx.tenant_id, ctx.lo, ctx.hi, n)
        values = [p["closed"] if metric == "closed" else p[metric]["minutes" if fmt == "duration" else "rate"]
                  for p in periods]
    return {"kind": "series", "labels": [_day(a) for a, _ in spans], "format": fmt, "better": better,
            "series": [{"name": name, "values": values}],
            "note": f"The last {n} periods of this length; the last point is the selected period"}


def _dataset(cfg: dict):
    alerts = cfg.get("dataset") == "alerts"
    model = Alert if alerts else Case
    date_col = Alert.created_at if alerts else (Case.resolved_at if cfg.get("basis") == "closed" else Case.created_at)
    where = []
    for key, allowed in (("severity", _SEVERITIES), ("status", None)):
        val = str(cfg.get(key) or "").strip().lower()
        if not val:
            continue
        if alerts:
            where.append(getattr(Alert, key) == val)
        elif key == "severity" and val in allowed:
            where.append(Case.severity == CaseSeverity(val))
        elif key == "status" and val in CaseStatus._value2member_map_:
            where.append(Case.status == CaseStatus(val))
        else:
            where.append(model.id.is_(None))  # an unknown value matches nothing, it does not widen the result
    if str(cfg.get("source") or "").strip():
        where.append(func.lower(model.source) == str(cfg["source"]).strip().lower())
    return alerts, model, date_col, where


async def _custom_chart(ctx: Context, cfg: dict) -> dict:
    alerts, model, date_col, where = _dataset(cfg)
    group = str(cfg.get("group_by") or "severity")
    style = cfg.get("style") if cfg.get("style") in ("bar", "pie", "line") else "bar"
    if group in TIME_GROUPS:
        got = await _by_time(ctx, model, date_col, group, *where)
        at = _buckets(ctx.lo, ctx.hi, group)
        return {"kind": "series", "labels": [_day(t) for t in at], "format": "count", "unit": group,
                "series": [{"name": "Alerts" if alerts else "Cases", "values": [got.get(t, 0) for t in at]}]}
    col = (ALERT_GROUPS if alerts else CASE_GROUPS).get(group)
    if col is None:
        return {"kind": "error", "message": f"Cannot group {'alerts' if alerts else 'cases'} by {group[:40]}"}
    rows = await _grouped(ctx, model, col, date_col, _SEVERITIES if group == "severity" else None, 12, *where)
    return {"kind": "bars", "style": "pie" if style == "pie" else "bar", "rows": rows}


async def _custom_table(ctx: Context, cfg: dict) -> dict:
    alerts, model, date_col, where = _dataset(cfg)
    allowed = ALERT_COLUMNS if alerts else CASE_COLUMNS
    names = [c for c in (cfg.get("columns") or []) if c in allowed] or ["id", "title", "severity", "status", "created_at"]
    try:
        limit = min(max(int(cfg.get("limit") or 10), 1), 50)
    except (TypeError, ValueError):
        limit = 10
    rows = (await ctx.db.execute(select(model.id, *[allowed[c] for c in names]).where(
        model.tenant_id == ctx.tenant_id, date_col >= ctx.lo, date_col < ctx.hi, *where)
        .order_by(date_col.desc(), model.id.desc()).limit(limit))).all()
    return {"kind": "table", "columns": [n.replace("_", " ").capitalize() for n in names],
            "rows": [[_v(x) for x in r[1:]] for r in rows],
            "case_ids": [None if alerts else r[0] for r in rows], "alert_ids": [r[0] if alerts else None for r in rows]}


def _opt(key, label, kind="select", choices=None, default=None):
    return {"key": key, "label": label, "type": kind, "choices": choices or [], "default": default}


_DATASET = _opt("dataset", "Data", choices=[["cases", "Cases"], ["alerts", "Alerts"]], default="cases")
_BASIS = _opt("basis", "Cases counted by", choices=[["created", "Date opened"], ["closed", "Date closed"]], default="created")
_FILTERS = [_opt("severity", "Only severity", choices=[["", "Any"], *[[s, s.capitalize()] for s in _SEVERITIES]], default=""),
            _opt("status", "Only status", "text", default=""), _opt("source", "Only source", "text", default="")]
_GROUPS = sorted({*CASE_GROUPS, *ALERT_GROUPS})

# type -> title, category, what it says, options, and the function that answers it (None: static content).
CATALOG: Dict[str, dict] = {}


def _add(type_: str, title: str, category: str, about: str, fn=None, options=None, width="half"):
    CATALOG[type_] = {"type": type_, "title": title, "category": category, "about": about, "fn": fn,
                      "options": options or [], "width": width}


_add("time_to_contain", "Detected to contained", "Outcomes", "Median time from detected to contained.",
     _lead_number("time_to_contain", "minutes", "duration", "down", "contained",
                  lambda r: f"{r['time_to_contain']['cases']} cases contained in the period"))
_add("time_to_recover", "Detected to recovered", "Outcomes", "Median time from detected to recovered.",
     _lead_number("time_to_recover", "minutes", "duration", "down", "recovered",
                  lambda r: f"{r['time_to_recover']['cases']} cases recovered in the period"))
_add("avoidable_rate", "Avoidable", "Outcomes", "Share of closed cases answered avoidable, of those answered yes or no.",
     _lead_number("avoidable", "rate", "percent", "down", "avoidable:yes",
                  lambda r: f"{r['avoidable']['yes']} yes, {r['avoidable']['no']} no; "
                            f"{r['avoidable']['unknown'] + r['avoidable']['not_set']} not answered"))
_add("proactive_rate", "Found proactively", "Outcomes", "Share of closed cases found by a threat hunt or a security brief.",
     _lead_number("proactive", "rate", "percent", "up", "proactive",
                  lambda r: f"{r['proactive']['cases']} of {r['closed']['value']} closed cases"))
_add("false_positive_rate", "False positives", "Outcomes", "Share of cases closed with an outcome that were false positives.",
     _lead_number("false_positive", "rate", "percent", "down", "false_positive",
                  lambda r: f"{r['false_positive']['cases']} of {r['false_positive']['of']} cases closed with an outcome"))
_add("sla_met", "SLA met", "Outcomes", "Share of closed cases without an SLA breach.",
     _lead_number("sla", "rate", "percent", "up", "sla_breached",
                  lambda r: f"{r['sla']['breached']} of {r['closed']['value']} closed cases breached an SLA"))
_add("root_causes", "Top root causes", "Outcomes", "The most frequent root causes of closed cases, repeats flagged.",
     _root_causes)
_add("found_by", "How incidents were found", "Outcomes", "Closed cases by their source.", _found_by)
_add("attack_matrix", "ATT&CK matrix", "Outcomes", "The ATT&CK tactics and techniques seen in cases, next to the ones "
     "in security briefs that matched your observables.", _attack_matrix, width="full")
_add("attack_techniques", "ATT&CK techniques", "Outcomes", "Techniques seen in cases, ranked: cases, median time to "
     "contain, whether any was avoidable.", _attack_techniques, width="full")
_add("cases_created", "Cases opened", "Cases", "Cases opened in the period.", _case_count(Case.created_at))
_add("cases_closed", "Cases closed", "Cases", "Cases closed in the period.", _case_count(Case.resolved_at))
_add("open_backlog", "Open backlog", "Cases", "Cases open right now.", _open_backlog)
_add("time_to_acknowledge", "Time to acknowledge", "Cases", "Median time from opened to acknowledged.",
     _case_median(Case.created_at, Case.acknowledged_at))
_add("time_to_resolve", "Time to resolve", "Cases", "Median time from opened to resolved.",
     _case_median(Case.created_at, Case.resolved_at))
_add("cases_over_time", "Cases opened and closed", "Cases", "Opened against closed, over the period.",
     _cases_over_time, width="full")
_add("cases_by_severity", "Cases by severity", "Cases", "Cases opened in the period, by severity.",
     _bars(Case, Case.severity, Case.created_at, _SEVERITIES))
_add("cases_by_outcome", "Cases by outcome", "Cases", "Cases closed in the period, by outcome.",
     _bars(Case, Case.outcome, Case.resolved_at, tuple(o.replace("_", " ") for o in CASE_OUTCOMES), "pie"))
_add("backlog_by_age", "Backlog by age", "Cases", "Open cases by how long they have been open.", _backlog_by_age)
_add("alerts_received", "Alerts received", "Alerts", "Alerts received in the period.", _alerts_received)
_add("alerts_over_time", "Alerts over time", "Alerts", "Alerts received, over the period.", _alerts_over_time,
     width="full")
_add("alerts_by_source", "Alerts by source", "Alerts", "Alerts received, by the tool that sent them.",
     _bars(Alert, Alert.source, Alert.created_at))
_add("alerts_by_severity", "Alerts by severity", "Alerts", "Alerts received, by severity.",
     _bars(Alert, Alert.severity, Alert.created_at, _SEVERITIES))
_add("top_detections", "Noisiest detections", "Alerts", "The kinds of alert received most often.",
     _alert_table("top_detections", ["Detection", "Source", "Alerts", "Pending"],
                  lambda r: [r["title"], r["source"], r["count"], r["pending"]]), width="full")
_add("top_devices", "Noisiest devices", "Alerts", "The devices with the most alerts.",
     _alert_table("top_devices", ["Device", "Alerts", "High or critical"], lambda r: [r["device"], r["count"], r["high"]]))
_add("suppression_rules", "Suppression rules that matched", "Alerts", "Rules that dismissed alerts at ingest.",
     _alert_table("suppression_rules", ["Rule", "Alerts"], lambda r: [r["name"], r["count"]]))
_add("trend", "Trend", "Custom", "One figure over the last periods of the same length.", _trend, width="full", options=[
    _opt("metric", "Figure", choices=[[k, v[0]] for k, v in TREND_METRICS.items()], default="closed"),
    _opt("periods", "Periods", "number", default=6)])
_add("custom_chart", "Custom chart", "Custom", "Count cases or alerts, grouped the way you choose.", _custom_chart,
     options=[_DATASET, _opt("group_by", "Group by", choices=[[g, g.replace("_", " ").capitalize()] for g in
                                                             [*_GROUPS, *TIME_GROUPS]], default="severity"),
              _opt("style", "Chart", choices=[["bar", "Bars"], ["pie", "Pie"]], default="bar"), _BASIS, *_FILTERS])
_add("custom_table", "Custom table", "Custom", "A list of cases or alerts with the columns you choose.", _custom_table,
     width="full", options=[
         _DATASET, _opt("columns", "Columns", "multiselect",
                        choices=[[c, c.replace("_", " ").capitalize()] for c in dict.fromkeys([*CASE_COLUMNS, *ALERT_COLUMNS])],
                        default=["id", "title", "severity", "status", "created_at"]),
         _opt("limit", "Rows", "number", default=10), _BASIS, *_FILTERS])
_add("heading", "Heading", "Layout", "A section title.", options=[_opt("text", "Text", "text", default="Section")],
     width="full")
_add("text", "Text", "Layout", "A paragraph of your own words.",
     options=[_opt("text", "Text", "textarea", default="")], width="full")
_add("divider", "Divider", "Layout", "A line between sections.", width="full")


def catalog() -> List[dict]:
    return [{k: v for k, v in w.items() if k != "fn"} for w in CATALOG.values()]


def clean(widgets: Any) -> List[dict]:
    """The widgets of a report as stored: known types and option keys only, bounded sizes. Raises ValueError."""
    if not isinstance(widgets, list) or len(widgets) > MAX_WIDGETS:
        raise ValueError(f"A report holds at most {MAX_WIDGETS} widgets")
    out, seen = [], set()
    for w in widgets:
        spec = CATALOG.get(w.get("type")) if isinstance(w, dict) else None
        if spec is None:
            raise ValueError("Unknown widget type")
        wid = str(w.get("id") or "")[:40]
        if not wid or wid in seen:
            raise ValueError("Every widget needs its own id")
        seen.add(wid)
        cfg_in = w.get("config") if isinstance(w.get("config"), dict) else {}
        cfg = {}
        for o in spec["options"]:
            val = cfg_in.get(o["key"], o["default"])
            if o["type"] == "multiselect":
                val = [str(x)[:60] for x in val][:20] if isinstance(val, list) else o["default"]
            elif val is not None:
                val = str(val)[:MAX_TEXT if o["type"] == "textarea" else 200]
            cfg[o["key"]] = val
        title = str(w.get("title") or "")[:120]
        out.append({"id": wid, "type": spec["type"], "width": "full" if w.get("width") == "full" else "half",
                    "title": title, "config": cfg})
    return out


async def data_for(db: AsyncSession, tenant_id: int, lo: datetime, hi: datetime, widgets: List[dict]) -> Dict[str, dict]:
    """The data of every widget, by widget id. One widget failing does not take the report down."""
    ctx, out = Context(db, tenant_id, lo, hi), {}
    for w in widgets:
        fn = CATALOG[w["type"]]["fn"]
        if fn is None:
            out[w["id"]] = {"kind": "static"}
            continue
        try:
            out[w["id"]] = await fn(ctx, w.get("config") or {})
        except Exception:  # noqa: BLE001 -- a broken widget is shown as such, the rest of the report still renders
            import logging
            logging.getLogger(__name__).exception("report widget %s failed", w["type"])
            await db.rollback()
            out[w["id"]] = {"kind": "error", "message": "This widget could not be computed."}
    return out


LEADERSHIP_TEMPLATE = [
    {"type": "heading", "config": {"text": "Is the team getting better?"}},
    {"type": "time_to_contain"}, {"type": "time_to_recover"}, {"type": "avoidable_rate"}, {"type": "proactive_rate"},
    {"type": "false_positive_rate"}, {"type": "sla_met"}, {"type": "root_causes"}, {"type": "found_by"},
    {"type": "trend", "config": {"metric": "time_to_contain", "periods": 6}},
    {"type": "heading", "config": {"text": "ATT&CK: seen in our cases"}},
    {"type": "attack_matrix"}, {"type": "attack_techniques"},
]
TEMPLATES = {"leadership": ("Leadership report", "Outcomes of the period against the period before. Nothing in it is "
                            "per analyst.", LEADERSHIP_TEMPLATE)}


def from_template(key: str) -> dict:
    name, description, widgets = TEMPLATES[key]
    return {"name": name, "description": description, "widgets": clean([
        {"id": f"w{i}", "width": CATALOG[w["type"]]["width"], **w} for i, w in enumerate(widgets)])}
