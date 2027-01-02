"""Alert pre-triage: rate every incoming alert before a person looks at it, and act on the clear ones.

Optional, per organization (`tenants.alert_pretriage`, see `normalise`). A sweep (app.tasks.pretriage) takes the
pending alerts that have no score yet and, for each:

1. collects signals from the organization's own history, without a model (`_collect`);
2. asks the model only when those signals do not settle it, one call per kind of alert (`_model_verdict`);
3. turns both into a priority, a verdict and a confidence with the reasons (`decide`);
4. in mode "act", promotes or dismisses when the confidence reaches the organization's threshold (`action_for`).

The scoring is pure (`fingerprint`, `entities`, `decide`, `action_for`) so the eval script and the tests run it
without a database. See docs/alerts/pretriage.md.
"""
import ipaddress
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import and_, distinct, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.errors import AISlotBusy
from app.models.artifact import Artifact
from app.models.audit_log import AuditLog
from app.models.case import Alert, Case, CaseSeverity, CaseStatus, TimelineEvent
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.enrichment_result import EnrichmentResult
from app.models.ioc import IOC
from app.services import ignored_indicators, ignored_lists
from app.utils.audit import create_audit_log
from app.utils.copilot_heuristics import detect_indicators

logger = logging.getLogger(__name__)

MODES = ("off", "score", "act")
VERDICTS = ("malicious", "suspicious", "benign")
HISTORY_DAYS = 30
NEW_KIND_HOURS = 24       # a kind of alert stays "new" this long after its first alert
MIN_DISMISSED = 5         # auto-dismiss guardrail: alerts of this kind people dismissed ...
MIN_DISMISS_DAYS = 3      # ... on at least this many different days (one bulk dismiss is one day)
MODEL_ALONE = 60          # confidence of a model verdict nothing else supports
MODEL_ALONE_CAP = 70      # ... and the most it reaches without a decision by people behind it
SHARE_VERDICT = timedelta(hours=1)   # one model verdict serves the same kind of alert this long
WAIT_FOR_MODEL = timedelta(minutes=10)  # an alert waits this long for a busy model before signals-only
BATCH = 200
FINGERPRINT_BATCH = 500
PAYLOAD_FOR_MODEL = 8_000
_OPEN = [CaseStatus.NEW, CaseStatus.OPEN, CaseStatus.IN_PROGRESS, CaseStatus.PENDING]


def normalise(cfg: Any) -> Dict[str, Any]:
    """The stored settings, with anything unreadable replaced by its default (off, never act)."""
    cfg = cfg if isinstance(cfg, dict) else {}

    def level(v, low):
        return v if isinstance(v, int) and not isinstance(v, bool) and low <= v <= 100 else None
    return {"mode": cfg.get("mode") if cfg.get("mode") in MODES else "off",
            "promote_at": level(cfg.get("promote_at"), 50), "dismiss_at": level(cfg.get("dismiss_at"), 80),
            "enabled_at": cfg.get("enabled_at") if isinstance(cfg.get("enabled_at"), str) else None}


# ---- pure scoring ----

# ponytail: fixed key lists; make them configurable per source if an integration's fields are missed.
_HOST_KEYS = {"host", "hostname", "host_name", "computer", "computer_name", "computername", "device", "device_name",
              "devicename", "endpoint", "agent_name", "machine", "workstation"}
_USER_KEYS = {"user", "username", "user_name", "account", "account_name", "userprincipalname",
              "user_principal_name", "upn", "srcuser", "dstuser", "targetusername", "subjectusername"}
_HOST_PATHS = {"agent.name", "host.name", "host.hostname", "predecoder.hostname", "device.hostname",
               "device.name", "observer.hostname"}
_USER_PATHS = {"user.name", "user.email", "actor.email", "actor.alternateid", "actor.name"}


def _named(payload: Any):
    """(kind, path, value) for every host and user an alert names, from well-known payload keys."""
    def walk(value, key, parent, depth):
        if isinstance(value, dict) and depth < 6:
            for k, v in value.items():
                yield from walk(v, str(k).lower(), key, depth + 1)
        elif isinstance(value, list) and depth < 6:
            for v in value[:20]:
                yield from walk(v, key, parent, depth + 1)
        elif isinstance(value, str) and 0 < len(value.strip()) <= 200:
            path = f"{parent}.{key}"
            if key in _HOST_KEYS or path in _HOST_PATHS:
                yield "host", path, value.strip().lower()
            elif key in _USER_KEYS or path in _USER_PATHS:
                yield "user", path, value.strip().lower()
    yield from walk(payload, "", "", 0)


def entities(payload: Any) -> Dict[str, Set[str]]:
    """The hosts and users an alert names."""
    out: Dict[str, Set[str]] = {"host": set(), "user": set()}
    for kind, _, value in _named(payload):
        out[kind].add(value)
    return out


# A collector reports on behalf of others: when the alert also names the host the event came from, that one wins.
_REPORTERS = {"agent.name", "observer.hostname", ".agent_name"}


def device(payload: Any) -> Optional[str]:
    """The one host an alert is about, for rankings: the host the event came from before the agent or collector
    that reported it. Several candidates of the same standing: the first alphabetically, so it never flips."""
    hosts = [(0 if path == "predecoder.hostname" else 2 if path in _REPORTERS else 1, value)
             for kind, path, value in _named(payload) if kind == "host"]
    return min(hosts)[1] if hosts else None


_VARIABLE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{22}\b|\b[0-9a-f]{32,64}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b|\d+",
                       re.IGNORECASE)


def fingerprint(source: Optional[str], title: Optional[str], payload: Any = None) -> str:
    """What kind of alert this is: the source and the title, with the parts that change from one firing to the
    next (numbers, addresses, hashes, the host or user the alert names) replaced."""
    text = (title or "").lower()
    ents = entities(payload)
    for value in sorted(ents["host"] | ents["user"], key=len, reverse=True):
        if len(value) >= 3:
            text = text.replace(value, "@")
    text = " ".join(_VARIABLE.sub("#", text).split())
    return f"{(source or '').lower()}|{text}"[:300]


def _public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def case_match_values(payload: Any) -> Set[str]:
    """Indicators specific enough to tie an alert to a case: hashes, domains, URLs and public IPs. Never a
    private address or an account, which unrelated alerts share."""
    text = json.dumps(payload or {}, default=str)
    return {i["value"] for i in detect_indicators(text, limit=20)
            if i["artifact_type"] in ("file_hash", "domain", "url")
            or (i["artifact_type"] == "ip" and _public_ip(i["value"]))}


_BASE = {"critical": 80, "high": 65, "medium": 45, "low": 25, "info": 10}


def _spike(s: dict) -> bool:
    return (s.get("hour") or 0) >= 10 and (s.get("hour") or 0) >= 5 * max(s.get("hourly_avg") or 0, 1)


def benign_history(s: dict) -> bool:
    """People already dismissed this kind of alert often enough for it to be repeated without them."""
    return ((s.get("dismissed") or 0) >= MIN_DISMISSED and (s.get("dismiss_days") or 0) >= MIN_DISMISS_DAYS
            and not s.get("promoted"))


def decide(severity: str, signals: dict, model: Optional[dict] = None) -> Dict[str, Any]:
    """Priority (0-100, for sorting), verdict, confidence (0-100) and the reasons, from the signals and, when
    they do not settle it, the model's verdict. `needs_model` says the signals alone were not decisive."""
    s = signals
    reasons: List[str] = []
    p = _BASE.get(severity, 45)
    dismissed, days, promoted = s.get("dismissed") or 0, s.get("dismiss_days") or 0, s.get("promoted") or 0
    intel, spike = list(s.get("intel") or []), _spike(s)
    if not s.get("seen"):
        p += 15
        reasons.append(f"New kind of alert: none like it before the last {NEW_KIND_HOURS} hours")
    elif s.get("new_entity"):
        p += 10
        reasons.append("Seen before, but never for this host or user")
    if spike:
        p += 10
        reasons.append(f"Volume spike: {s['hour']} in the last hour")
    if intel:
        p += 30
        reasons.append("Known bad indicator: " + ", ".join(intel[:3]))
    if s.get("open_case_id"):
        p += 15
        reasons.append(f"Shares an indicator or host with open case #{s['open_case_id']}")
    if s.get("ignored"):
        reasons.append("Not counted, on the ignored indicators list: " + ", ".join(s["ignored"][:3]))
    if promoted:
        p += 15
        reasons.append(f"People promoted {promoted} alert{'s' if promoted != 1 else ''} like this in {HISTORY_DAYS} days")
    if benign_history(s):
        p -= 30
        reasons.append(f"People dismissed {dismissed} alerts like this on {days} different days, none promoted")
    elif dismissed:
        p -= 10 if not promoted else 0
        reasons.append(f"People dismissed {dismissed} alert{'s' if dismissed != 1 else ''} like this")

    verdict, confidence, needs_model = None, 0, False
    if intel:
        verdict, confidence = "malicious", 90
    elif s.get("open_case_id"):
        verdict, confidence = "suspicious", 85
    elif promoted >= 3 and promoted > 2 * dismissed:
        verdict, confidence = "suspicious", min(95, 70 + 5 * promoted)
    elif benign_history(s) and not s.get("new_entity") and not spike:
        verdict, confidence = "benign", min(97, 75 + 2 * dismissed)
    else:
        needs_model = True
        mv = (model or {}).get("verdict")
        if mv in VERDICTS:
            verdict, confidence = mv, MODEL_ALONE
            if mv == "benign":
                p -= 20
                if dismissed and not promoted:
                    confidence = 75   # people's decisions agree
            else:
                p += 20 if mv == "malicious" else 5
                if promoted and promoted >= dismissed:
                    confidence = 85   # people's decisions agree (one promotion among many dismissals does not)
                elif not s.get("seen") or s.get("new_entity") or spike:
                    confidence = MODEL_ALONE_CAP  # unusual, but nobody has confirmed anything
            if model.get("reason"):
                reasons.append(f"Model: {str(model['reason'])[:300]}")
    return {"priority": max(0, min(100, p)), "verdict": verdict, "confidence": confidence, "reasons": reasons,
            "needs_model": needs_model}


def action_for(result: dict, severity: str, signals: dict, cfg: dict) -> Optional[str]:
    """"promote", "dismiss" or None. The dismiss guardrails are fixed here, not settings: it only ever repeats a
    decision people already made several times, and never on a high alert, an intel hit or an open case. A match
    that was not counted because the indicator is on the ignored list still blocks it: ignored is not benign."""
    verdict, confidence = result.get("verdict"), result.get("confidence") or 0
    if verdict in ("malicious", "suspicious") and cfg.get("promote_at") is not None and confidence >= cfg["promote_at"]:
        return "promote"
    if (verdict == "benign" and cfg.get("dismiss_at") is not None and confidence >= cfg["dismiss_at"]
            and severity not in ("critical", "high") and not signals.get("intel")
            and not signals.get("open_case_id") and not signals.get("ignored") and benign_history(signals)):
        return "dismiss"
    return None


# ---- signals from the organization's history ----

def _by_people(action: str, status: str):
    return and_(AuditLog.action == action, Alert.status == status)


async def _history(db: AsyncSession, tenant_id: int, fps: List[str], now: datetime) -> Dict[str, dict]:
    """Per kind of alert: how many there were, and what people did with them. Only decisions by a person count
    (an audit row with a user, not written through MCP), on alerts that still stand as decided: never those of
    suppression rules, workflows or pre-triage itself, so it cannot learn from its own output."""
    since = now - timedelta(days=HISTORY_DAYS)
    out = {fp: {"seen": 0, "hour": 0, "hourly_avg": 0.0, "dismissed": 0, "dismiss_days": 0, "promoted": 0}
           for fp in fps}
    rows = await db.execute(
        select(Alert.fingerprint,
               func.count().filter(Alert.created_at < now - timedelta(hours=NEW_KIND_HOURS)),
               func.count().filter(Alert.created_at >= now - timedelta(hours=1)))
        .where(Alert.tenant_id == tenant_id, Alert.fingerprint.in_(fps), Alert.created_at >= since)
        .group_by(Alert.fingerprint))
    for fp, seen, hour in rows:
        out[fp].update(seen=seen, hour=hour, hourly_avg=round(seen / (HISTORY_DAYS * 24), 2))
    rows = await db.execute(
        select(Alert.fingerprint, AuditLog.action, func.count(distinct(Alert.id)),
               func.count(distinct(func.date(AuditLog.created_at))))
        .join(Alert, Alert.id == AuditLog.entity_id)
        .where(AuditLog.tenant_id == tenant_id, AuditLog.entity_type == "alert", AuditLog.created_at >= since,
               AuditLog.user_id.isnot(None), AuditLog.actor.is_(None),
               Alert.tenant_id == tenant_id, Alert.fingerprint.in_(fps),
               or_(_by_people("alert_dismissed", "dismissed"), _by_people("alert_promoted", "promoted")))
        .group_by(Alert.fingerprint, AuditLog.action))
    for fp, action, alerts, days in rows:
        if action == "alert_dismissed":
            out[fp].update(dismissed=alerts, dismiss_days=days)
        else:
            out[fp]["promoted"] = alerts
    return out


async def _known_entities(db: AsyncSession, tenant_id: int, fp: str, before_id: int) -> Set[str]:
    # ponytail: the 200 latest alerts of the kind, compared in memory; an alert_entities table if kinds get larger.
    payloads = (await db.execute(select(Alert.payload).where(
        Alert.tenant_id == tenant_id, Alert.fingerprint == fp, Alert.id < before_id)
        .order_by(Alert.id.desc()).limit(200))).scalars().all()
    known: Set[str] = set()
    for p in payloads:
        e = entities(p)
        known |= e["host"] | e["user"]
    return known


async def _intel(db: AsyncSession, tenant_id: int, values: Set[str]) -> Tuple[Set[str], Set[str]]:
    """Which of these values the organization already rates as bad: its active IOCs, and those enrichment calls malicious.
    Read-only: pre-triage starts no lookups (ponytail: enrich alert indicators here if the hit rate is too low)."""
    if not values:
        return set(), set()
    iocs = (await db.execute(select(IOC.value).where(
        IOC.tenant_id == tenant_id, IOC.status == "active", IOC.value.in_(values)))).scalars().all()
    enriched = (await db.execute(select(EnrichmentResult.indicator_value).where(
        EnrichmentResult.tenant_id == tenant_id, EnrichmentResult.verdict == "malicious",
        EnrichmentResult.indicator_value.in_(values)))).scalars().all()
    return set(iocs), set(enriched)


async def _ignored(db: AsyncSession, tenant_id: int, found: List[Dict[str, str]], own_iocs: Set[str],
                   now: datetime) -> Dict[str, str]:
    """{value: the entry that covers it}, from the organization's ignored indicators and the lists it subscribes to.
    A subscribed list never overrules an active IOC of the organization: somebody else keeps the list, and its people
    called this value bad. Only the organization's own entries do."""
    own = ignored_indicators.covering(found, await ignored_indicators.active_patterns(db, tenant_id, now))
    lists = await ignored_lists.shared_patterns(db, tenant_id, now)
    shared = {v: f"{p}, list {lists[p]}" for v, p in ignored_indicators.covering(found, lists).items() if v not in own_iocs}
    return {**shared, **own}


async def _open_cases(db: AsyncSession, tenant_id: int, values: Set[str], hosts: Set[str]) -> Dict[str, int]:
    """value or host -> the most recently updated open case that holds it."""
    found: Dict[str, tuple] = {}

    def keep(key, case_id, stamp):
        if key not in found or (stamp, case_id) > found[key]:
            found[key] = (stamp, case_id)
    stamp = func.coalesce(Case.updated_at, Case.created_at)
    open_case = and_(Case.tenant_id == tenant_id, Case.status.in_(_OPEN))
    if values:
        for value, cid, at in await db.execute(
                select(Artifact.value, Case.id, stamp).join(CaseArtifact, CaseArtifact.artifact_id == Artifact.id)
                .join(Case, Case.id == CaseArtifact.case_id)
                .where(Artifact.tenant_id == tenant_id, Artifact.value.in_(values), open_case)):
            keep(value, cid, at)
        for value, cid, at in await db.execute(
                select(IOC.value, Case.id, stamp).join(Case, Case.id == IOC.case_id)
                .where(IOC.tenant_id == tenant_id, IOC.value.in_(values), open_case)):
            keep(value, cid, at)
    if hosts:
        for name, cid, at in await db.execute(
                select(func.lower(CaseAsset.name), Case.id, stamp).join(Case, Case.id == CaseAsset.case_id)
                .where(CaseAsset.tenant_id == tenant_id, CaseAsset.asset_type == "host",
                       func.lower(CaseAsset.name).in_(hosts), open_case)):
            keep(f"host:{name}", cid, at)
    return {k: v[1] for k, v in found.items()}


# ---- the sweep ----

async def ensure_fingerprints(db: AsyncSession, tenant_id: int, now: datetime) -> int:
    """Give the organization's recent alerts their fingerprint (new alerts, and the last 30 days when the feature
    is first turned on). Returns how many are still missing one after this batch."""
    since = now - timedelta(days=HISTORY_DAYS)
    missing = and_(Alert.tenant_id == tenant_id, Alert.fingerprint.is_(None), Alert.created_at >= since)
    if await stamp(db, tenant_id, since=since) < FINGERPRINT_BATCH:
        return 0
    return (await db.execute(select(func.count()).select_from(Alert).where(missing))).scalar_one()


async def stamp(db: AsyncSession, tenant_id: int, *, since: Optional[datetime] = None, limit: int = FINGERPRINT_BATCH) -> int:
    """Stamp a batch of the organization's alerts, newest first, with their kind and device. Returns how many.
    Runs for every organization (the alerts dashboard groups by both), whether or not pre-triage is on."""
    missing = [Alert.tenant_id == tenant_id, Alert.fingerprint.is_(None)]
    if since is not None:
        missing.append(Alert.created_at >= since)
    rows = (await db.execute(select(Alert.id, Alert.source, Alert.title, Alert.payload).where(*missing)
                             .order_by(Alert.id.desc()).limit(limit))).all()
    for aid, source, title, payload in rows:
        await db.execute(update(Alert).where(Alert.id == aid, Alert.tenant_id == tenant_id)
                         .values(fingerprint=fingerprint(source, title, payload), device=(device(payload) or "")[:200] or None))
    await db.commit()
    return len(rows)


async def _shared_verdict(db: AsyncSession, tenant_id: int, fp: str, bucket: str, now: datetime) -> Optional[dict]:
    row = (await db.execute(select(Alert.pretriage).where(
        Alert.tenant_id == tenant_id, Alert.fingerprint == fp, Alert.created_at >= now - SHARE_VERDICT,
        Alert.pretriage["bucket"].as_string() == bucket, Alert.pretriage["model"].as_string().isnot(None))
        .order_by(Alert.id.desc()).limit(1))).scalar()
    return (row or {}).get("model") if isinstance(row, dict) else None


def _aware(dt: Optional[datetime]) -> datetime:
    dt = dt or datetime.now(timezone.utc)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


async def sweep_tenant(db: AsyncSession, tenant_id: int, cfg: dict, *, ai=None, limit: int = BATCH,
                       now: Optional[datetime] = None) -> Dict[str, int]:
    """Score (and in mode "act", promote or dismiss) the organization's pending alerts that have no score yet.
    `ai` is an AIService (or a stub with `pretriage_alert`); None means signals only."""
    stats = {"scored": 0, "promoted": 0, "dismissed": 0, "model_calls": 0, "waiting": 0}
    cfg = normalise(cfg)
    if cfg["mode"] == "off" or not cfg["enabled_at"]:
        return stats
    now = now or datetime.now(timezone.utc)
    if await ensure_fingerprints(db, tenant_id, now):
        return stats  # history first: scoring against half of it would call known noise "new"
    batch = (await db.execute(select(Alert).where(
        Alert.tenant_id == tenant_id, Alert.status == "pending", Alert.priority.is_(None),
        Alert.created_at >= datetime.fromisoformat(cfg["enabled_at"])).order_by(Alert.id).limit(limit))).scalars().all()
    if not batch:
        return stats

    # Read everything needed from the batch up front: the per-alert commits below expire the ORM objects.
    items = [{"id": a.id, "fp": a.fingerprint, "severity": a.severity, "title": a.title, "source": a.source,
              "payload": a.payload, "created_at": _aware(a.created_at), "ents": entities(a.payload),
              "values": case_match_values(a.payload),
              "found": detect_indicators(json.dumps(a.payload or {}, default=str), limit=20)} for a in batch]
    for i in items:
        i["indicators"] = {f["value"] for f in i["found"]}
    fps = sorted({i["fp"] for i in items})
    history = await _history(db, tenant_id, fps, now)
    first_id = {fp: min(i["id"] for i in items if i["fp"] == fp) for fp in fps}
    known = {fp: await _known_entities(db, tenant_id, fp, first_id[fp]) for fp in fps if history[fp]["seen"]}
    own_iocs, enriched = await _intel(db, tenant_id, set().union(*(i["indicators"] for i in items)))
    bad = own_iocs | enriched
    cases = await _open_cases(db, tenant_id, set().union(*(i["values"] for i in items)),
                              set().union(*(i["ents"]["host"] for i in items)))
    ignored = await _ignored(db, tenant_id, [f for i in items for f in i["found"]], own_iocs, now)
    verdicts: Dict[tuple, Optional[dict]] = {}
    model_ok, busy = ai is not None, False
    after_commit: List[Any] = []

    for it in items:
        named = it["ents"]["host"] | it["ents"]["user"]
        hits = (it["indicators"] & bad) | (it["values"] & cases.keys())  # what counts, unless it is on the ignored list
        matches = [cases[v] for v in it["values"] if v in cases and v not in ignored] + \
                  [cases[f"host:{h}"] for h in it["ents"]["host"] if f"host:{h}" in cases]
        signals = {**history[it["fp"]],
                   "new_entity": bool(history[it["fp"]]["seen"] and named and not (named & known.get(it["fp"], set()))),
                   "intel": sorted((it["indicators"] & bad) - ignored.keys()),
                   "open_case_id": max(matches) if matches else None,
                   "ignored": [f"{v} ({ignored[v]})" for v in sorted(hits & ignored.keys())]}
        result = decide(it["severity"], signals)
        bucket = f"{int(signals['new_entity'])}{int(bool(signals['intel']))}{int(bool(signals['open_case_id']))}"
        if signals["ignored"]:
            bucket += "i"  # the model reads the reasons, so these alerts do not share a verdict with the others
        model, model_status = None, "not needed"
        if result["needs_model"]:
            key = (it["fp"], bucket)
            if key not in verdicts:
                verdicts[key] = await _shared_verdict(db, tenant_id, it["fp"], bucket, now)
                if verdicts[key] is None and model_ok and not busy:
                    stats["model_calls"] += 1
                    try:
                        verdicts[key] = await ai.pretriage_alert({
                            "title": it["title"], "source": it["source"], "severity": it["severity"],
                            "payload": json.dumps(it["payload"] or {}, default=str)[:PAYLOAD_FOR_MODEL],
                            "signals": result["reasons"]})
                    except AISlotBusy:
                        busy = True
                    if verdicts[key] is None and not busy:
                        model_ok = False  # the provider is failing: do not ask again for every alert of the sweep
            model = verdicts[key]
            if model is None and busy and now - it["created_at"] < WAIT_FOR_MODEL:
                stats["waiting"] += 1
                continue  # left unscored: the next sweep asks again
            model_status = "used" if model else "unavailable"
            result = decide(it["severity"], signals, model)

        alert = (await db.execute(select(Alert).where(Alert.id == it["id"], Alert.tenant_id == tenant_id)
                                  .with_for_update().execution_options(populate_existing=True))).scalars().first()
        if alert is None or alert.status != "pending":
            await db.rollback()
            continue  # a person or a workflow got there first
        was_reopened = bool((alert.pretriage or {}).get("reopened"))
        proposed = action_for(result, it["severity"], signals, cfg)
        record = {"verdict": result["verdict"], "confidence": result["confidence"], "reasons": result["reasons"],
                  "signals": signals, "bucket": bucket, "model": model, "model_status": model_status,
                  "proposed": proposed, "action": None, "at": now.isoformat(), "reopened": was_reopened}
        alert.priority = result["priority"]
        if proposed and cfg["mode"] == "act" and not was_reopened:
            if proposed == "promote":
                record["case_id"] = await _promote(db, alert, result, signals, it["ents"], after_commit)
                record["action"] = "promoted"
                stats["promoted"] += 1
            else:
                await _dismiss(db, alert, result)
                record["action"] = "dismissed"
                stats["dismissed"] += 1
        alert.pretriage = record
        await db.commit()
        stats["scored"] += 1
        for fn in after_commit:
            fn()
        after_commit.clear()
    return stats


def _case_severity(result: dict, alert: Alert) -> CaseSeverity:
    try:
        return CaseSeverity(alert.severity)
    except ValueError:
        return CaseSeverity.MEDIUM


async def _promote(db: AsyncSession, alert: Alert, result: dict, signals: dict, ents: dict, after_commit: list) -> int:
    """Attach the alert to the open case it matches, or to one case per kind of alert per 24 hours (an outbreak
    on 200 hosts is one case with 200 assets, not 200 cases)."""
    from app.services.case_service import add_alert_artifacts
    from app.services.email_intake import evidence_ids
    from app.workflows.events import emit_event
    from app.workflows.nodes.alerts import find_or_create_grouped_case  # late: the nodes import services
    why = (f"Alert pre-triage: {result['verdict']}, confidence {result['confidence']}.\n"
           + "\n".join(f"- {r}" for r in result["reasons"]))
    tenant_id, case, created, triage_id = alert.tenant_id, None, False, None
    if signals.get("open_case_id"):
        case = (await db.execute(select(Case).where(
            Case.id == signals["open_case_id"], Case.tenant_id == tenant_id, Case.status.in_(_OPEN)))).scalars().first()
    if case is None:
        case, created, triage_id = await find_or_create_grouped_case(
            db, tenant_id=tenant_id, group_key=f"pretriage:{alert.fingerprint}", window_hours=24,
            case_data={"title": (alert.title or "Alert")[:300], "description": why,
                       "severity": _case_severity(result, alert), "tags": ["pre-triage"], "source": "automation"})
    alert.status, alert.case_id = "promoted", case.id
    await add_alert_artifacts(db, case=case, alert=alert, user_id=None)
    have = {n for n in (await db.execute(select(func.lower(CaseAsset.name)).where(
        CaseAsset.case_id == case.id, CaseAsset.tenant_id == tenant_id))).scalars().all()}
    for host in sorted(ents["host"] - have)[:20]:
        db.add(CaseAsset(case_id=case.id, tenant_id=tenant_id, name=host, asset_type="host",
                         description=f"From alert {alert.id}"))
    if not created:
        db.add(TimelineEvent(case_id=case.id, event_type="comment",
                             content=f"Alert #{alert.id} \"{(alert.title or '')[:200]}\" added. {why}"))
    await create_audit_log(db=db, entity_type="alert", entity_id=alert.id, action="alert_promoted",
                           tenant_id=tenant_id, user_id=None, actor="pretriage",
                           changes={"case_id": case.id, "by": "pretriage", "confidence": result["confidence"]})
    await db.flush()
    alert_id, case_id = alert.id, case.id
    if evidence_ids(alert.payload):
        from app.tasks.email_intake import copy_email_evidence_task
        after_commit.append(lambda: copy_email_evidence_task.delay(alert_id, case_id))
    if created:
        from app.tasks.triage import run_case_triage_task
        after_commit.append(lambda: run_case_triage_task.delay(triage_id))
        after_commit.append(lambda: emit_event(tenant_id, "case.created", case_id=case_id))
    return case_id


async def _dismiss(db: AsyncSession, alert: Alert, result: dict) -> None:
    alert.status = "dismissed"
    alert.dismiss_reason = ("Pre-triage: " + "; ".join(result["reasons"]))[:1000]
    await create_audit_log(db=db, entity_type="alert", entity_id=alert.id, action="alert_dismissed",
                           tenant_id=alert.tenant_id, user_id=None, actor="pretriage",
                           changes={"by": "pretriage", "confidence": result["confidence"]})


async def reopen(db: AsyncSession, *, alert: Alert, user_id: int) -> None:
    """Put a dismissed alert back in the queue. Pre-triage never acts on it again (it may still score it)."""
    alert.status = "pending"
    alert.pretriage = {**(alert.pretriage or {}), "reopened": True}
    await create_audit_log(db=db, entity_type="alert", entity_id=alert.id, action="alert_reopened",
                           tenant_id=alert.tenant_id, user_id=user_id, changes={"was": alert.dismiss_reason})
    await db.flush()


async def stats(db: AsyncSession, tenant_id: int, now: Optional[datetime] = None) -> Dict[str, int]:
    """Last 30 days: what pre-triage did by itself, and how often a person overruled it."""
    since = (now or datetime.now(timezone.utc)) - timedelta(days=HISTORY_DAYS)
    action = Alert.pretriage["action"].as_string()
    base = and_(Alert.tenant_id == tenant_id, Alert.created_at >= since)

    async def count(*where):
        return (await db.execute(select(func.count()).select_from(Alert).where(base, *where))).scalar_one()
    overruled_promotions = (await db.execute(
        select(func.count()).select_from(Alert).join(Case, Case.id == Alert.case_id)
        .where(base, action == "promoted", Case.outcome.in_(("false_positive", "legitimate"))))).scalar_one()
    return {"scored": await count(Alert.priority.isnot(None)),
            "promoted": await count(action == "promoted"), "dismissed": await count(action == "dismissed"),
            "would_promote": await count(Alert.pretriage["proposed"].as_string() == "promote", action.is_(None)),
            "would_dismiss": await count(Alert.pretriage["proposed"].as_string() == "dismiss", action.is_(None)),
            "reopened": await count(action == "dismissed", Alert.pretriage["reopened"].as_string() == "true"),
            "promoted_false_positive": overruled_promotions}
