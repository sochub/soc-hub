"""Alert triage from Slack: mention the bot in the thread of an alert notification, or list the queue.

A workflow that an alert triggered posts its notification with the `slack_post_message` node, and that step keeps
the channel and message timestamp it posted to. A mention in that thread (`@sochub dismiss <note>`,
`@sochub promote`, `@sochub promote to 42`) is therefore about that run's alert: no id to type, no new table.
The person must be linked (see slack_actions._platform_user) and the action is recorded under their name.
"""
import logging
import re
from typing import Optional, Tuple

from sqlalchemy import case as sql_case, select

from app.core.config import settings
from app.db.session import AsyncSessionLocal
from app.models.case import Alert, Case, CaseSeverity
from app.models.workflow import WorkflowRun, WorkflowRunStep
from app.services import alert_service
from app.services.case_service import create_case_record
from app.services.slack_actions import _platform_user, _slack_email
from app.services.slack_service import SlackError, load_integration, slack_call
from app.utils.tenant_state import tenant_deactivated
from app.workflows.templating import slack_escape

logger = logging.getLogger(__name__)

UNLINKED = "Your Slack account isn't linked to a sochub analyst in this tenant. Ask an admin to invite the email on your Slack profile."
USAGE = ("In the thread of an alert notification, mention me with one of:\n"
         "• `dismiss <note>`: dismiss the alert, the note is optional\n"
         "• `promote`: open a new case from the alert\n"
         "• `promote to <case id>`: add the alert to an existing case")
NO_ALERT = ("I can't tell which alert this thread is about. I only know the threads of messages a workflow posted "
            "for an alert with the *Slack: post message* step. Use `/sochub alerts` to see the queue.")
_MENTION = re.compile(r"<@[A-Z0-9]+>")
_PROMOTE_TO = re.compile(r"(?:to\s+)?(?:case\s+)?#?(\d{1,10})", re.I)
_SEVERITY_ORDER = sql_case({"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Alert.severity, else_=4)


def parse_mention(text: str) -> Tuple[str, str]:
    """('dismiss' | 'promote' | '', the rest of the message) from the text of a mention."""
    words = _MENTION.sub(" ", text or "").strip()
    verb, _, rest = words.partition(" ")
    verb = verb.lower().strip(":,.")
    verb = {"cancel": "dismiss", "close": "dismiss", "escalate": "promote"}.get(verb, verb)
    return (verb if verb in ("dismiss", "promote") else ""), rest.strip()


def alert_url(alert_id: int) -> str:
    base = (settings.FRONTEND_URL or "").rstrip("/")
    return f"{base}/alerts?alert={alert_id}" if base else ""


def _link(url: str, label: str) -> str:
    return f"<{url}|{label}>" if url else label


async def alert_for_thread(db, tenant_id: int, channel: str, thread_ts: str) -> Optional[Alert]:
    """The alert whose workflow run posted the message this thread hangs from.
    ponytail: scans the JSON output of the tenant's alert-run steps without an index; add an expression index
    on (output->>'ts') if alert workflows post more than a few hundred thousand messages."""
    return (await db.execute(
        select(Alert).join(WorkflowRun, WorkflowRun.alert_id == Alert.id)
        .join(WorkflowRunStep, WorkflowRunStep.run_id == WorkflowRun.id)
        .where(WorkflowRun.tenant_id == tenant_id, Alert.tenant_id == tenant_id,
               WorkflowRun.is_dry_run.isnot(True),
               WorkflowRunStep.output["ts"].as_string() == thread_ts,
               WorkflowRunStep.output["channel"].as_string() == channel)
        .order_by(WorkflowRun.id.desc()).limit(1))).scalars().first()


async def act(db, tenant_id: int, alert: Alert, user, verb: str, rest: str) -> str:
    """Dismiss or promote `alert` as `user`; returns the reply for the thread. Commits."""
    from app.services import email_intake
    from app.tasks.triage import run_case_triage_task
    from app.workflows.events import emit_event

    who = slack_escape(user.full_name or user.email)
    if alert.status != "pending":
        where = f" (case {_link(_case_url(alert.case_id), f'#{alert.case_id}')})" if alert.case_id else ""
        return f"Alert #{alert.id} is already {alert.status}{where}. Nothing changed."
    if verb == "dismiss":
        note = rest[:1000] or None
        await alert_service.dismiss_alert(db, alert=alert, user_id=user.id, reason=note)
        await db.commit()
        return f":no_bell: Alert #{alert.id} dismissed by {who}" + (f": {slack_escape(note)}" if note else ".")
    created = False
    if rest:
        m = _PROMOTE_TO.fullmatch(rest)
        case = (await db.execute(select(Case).where(
            Case.id == int(m.group(1)), Case.tenant_id == tenant_id))).scalars().first() if m else None
        if not case:
            return "Case not found. Use `promote` for a new case or `promote to <case id>`."
    else:
        sev = alert.severity if alert.severity in CaseSeverity._value2member_map_ else "medium"
        case, triage_id = await create_case_record(db, tenant_id=tenant_id, user_id=user.id, data={
            "title": (alert.title or "Alert")[:200], "severity": CaseSeverity(sev), "source": alert.source or "slack",
            "description": f"Created from {alert.source} alert #{alert.id}, promoted from Slack."})
        created = True
    await alert_service.promote_alert(db, alert=alert, case=case, user_id=user.id)
    alert_id, case_id = alert.id, case.id
    await db.commit()
    await email_intake.copy_email_evidence(alert=alert, case_id=case_id, user_id=user.id)
    if created:
        run_case_triage_task.delay(triage_id)
        emit_event(tenant_id, "case.created", case_id=case_id)
    link = _link(_case_url(case_id), f"#{case_id}")
    return f":white_check_mark: Alert #{alert_id} promoted by {who} to {'new ' if created else ''}case {link}."


def _case_url(case_id: int) -> str:
    base = (settings.FRONTEND_URL or "").rstrip("/")
    return f"{base}/cases/{case_id}" if base else ""


async def handle_mention(tenant_id: int, event: dict) -> None:
    """One `app_mention` event: act on the thread's alert and answer in the thread."""
    channel, user_id, ts = event.get("channel"), event.get("user"), event.get("ts")
    if not (channel and user_id and ts) or event.get("bot_id"):
        return
    thread = event.get("thread_ts")
    async with AsyncSessionLocal() as db:
        if await tenant_deactivated(db, tenant_id):
            return
        try:
            _, token = await load_integration(db, tenant_id)
        except SlackError:
            return
        verb, rest = parse_mention(event.get("text", ""))
        try:
            user = await _platform_user(db, tenant_id, await _slack_email(token, user_id), user_id)
            if not user:  # only the person who typed sees this
                await slack_call(token, "chat.postEphemeral", channel=channel, user=user_id, text=UNLINKED,
                                 **({"thread_ts": thread} if thread else {}))
                return
            alert = await alert_for_thread(db, tenant_id, channel, thread) if thread else None
            if not verb:
                reply = USAGE
            elif not alert:
                reply = NO_ALERT
            else:
                reply = await act(db, tenant_id, alert, user, verb, rest)
            await slack_call(token, "chat.postMessage", channel=channel, thread_ts=thread or ts, text=reply)
        except SlackError:
            logger.exception("Slack alert mention failed for tenant %s", tenant_id)


async def pending_text(db, tenant_id: int, limit: int = 15) -> str:
    """The `/sochub alerts` answer: the pending queue, worst first, each linking to the alert."""
    rows = (await db.execute(
        select(Alert.id, Alert.severity, Alert.title, Alert.source)
        .where(Alert.tenant_id == tenant_id, Alert.status == "pending")
        .order_by(Alert.priority.desc().nulls_last(), _SEVERITY_ORDER, Alert.id.desc()).limit(limit + 1))).all()
    if not rows:
        return "No pending alerts. :sparkles:"
    lines = [f"• {_link(alert_url(i), f'#{i}')} *{slack_escape(sev or 'medium')}* {slack_escape((title or '')[:120])}"
             f" _{slack_escape(src or '')}_" for i, sev, title, src in rows[:limit]]
    base = (settings.FRONTEND_URL or "").rstrip("/")
    more = f"\nMore are waiting: {_link(f'{base}/alerts', 'open the queue')}." if len(rows) > limit and base else ""
    return "*Pending alerts*\n" + "\n".join(lines) + more
