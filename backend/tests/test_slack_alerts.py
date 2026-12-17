"""Alert triage from Slack: a mention in the thread of an alert notification, and `/sochub alerts`."""
import asyncio
import secrets

from sqlalchemy import delete, select

from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.models.audit_log import AuditLog
from app.models.case import Alert, Case, TimelineEvent
from app.models.case_triage import CaseTriageResult
from app.models.membership import TenantMembership
from app.models.notification import CaseFollower, Notification
from app.models.slack_integration import SlackIntegration
from app.models.tenant import Tenant
from app.models.user import User
from app.models.workflow import Workflow, WorkflowRun, WorkflowRunStep
from app.services import slack_alerts
from app.utils.crypto import encrypt


def test_parse_mention():
    p = slack_alerts.parse_mention
    assert p("<@U0BOT> dismiss known scanner") == ("dismiss", "known scanner")
    assert p("<@U0BOT>  Promote") == ("promote", "")
    assert p("<@U0BOT> cancel lab host") == ("dismiss", "lab host")
    assert p("<@U0BOT> what is this")[0] == ""
    assert p("") == ("", "")


async def _scenario(monkeypatch):
    await engine.dispose()
    h = secrets.token_hex(3)
    sent = []

    async def fake_email(token, slack_user_id):
        return f"al-{h}@example.com" if slack_user_id == "UOK" else None

    async def fake_call(token, method, **args):
        sent.append((method, args))
        return {"ok": True}

    import app.tasks.triage as tt
    import app.workflows.events as ev
    monkeypatch.setattr(slack_alerts, "_slack_email", fake_email)
    monkeypatch.setattr(slack_alerts, "slack_call", fake_call)
    monkeypatch.setattr(tt.run_case_triage_task, "delay", lambda *a: None)
    monkeypatch.setattr(ev, "emit_event", lambda *a, **k: None)

    async with AsyncSessionLocal() as db:
        t, other = Tenant(name="al", slug=f"al-{h}"), Tenant(name="al2", slug=f"al2-{h}")
        db.add_all([t, other])
        await db.flush()
        u = User(email=f"al-{h}@example.com", full_name="Ana <Lima>", is_active=True,
                 hashed_password=get_password_hash(secrets.token_urlsafe(16)))
        db.add(u)
        await db.flush()
        db.add(TenantMembership(user_id=u.id, tenant_id=t.id, role="analyst"))
        db.add(SlackIntegration(tenant_id=t.id, team_id=f"T{h}", bot_token_enc=encrypt("xoxb-x"),
                                signing_secret_enc=encrypt("s")))
        alerts = [Alert(tenant_id=t.id, source="wazuh", title=f"Alert {i} <!channel>", severity="high", payload={})
                  for i in range(3)]
        foreign = Alert(tenant_id=other.id, source="wazuh", title="foreign", severity="high", payload={})
        wf = Workflow(tenant_id=t.id, name="notify", trigger_type="alert.created", graph={})
        db.add_all([*alerts, foreign, wf])
        await db.flush()
        for i, a in enumerate([*alerts, foreign]):  # the foreign alert's run claims a thread in this tenant's channel
            run = WorkflowRun(tenant_id=a.tenant_id, workflow_id=wf.id, workflow_version=1, alert_id=a.id, graph_snapshot={})
            db.add(run)
            await db.flush()
            db.add(WorkflowRunStep(run_id=run.id, node_id="post", status="succeeded", output={"channel": "C1", "ts": f"100.{i}"}))
        await db.commit()
        tid, oid, uid, a0, a1, a2, fid = t.id, other.id, u.id, alerts[0].id, alerts[1].id, alerts[2].id, foreign.id

    def mention(text, thread, user="UOK"):
        sent.clear()
        return slack_alerts.handle_mention(tid, {"channel": "C1", "ts": "200.1", "thread_ts": thread, "user": user, "text": text})

    async def status(alert_id):
        async with AsyncSessionLocal() as db:
            a = await db.get(Alert, alert_id)
            return a.status, a.dismiss_reason, a.case_id
    try:
        await mention("<@UBOT> dismiss lab scan", "100.0", user="USTRANGER")  # not linked: told privately, nothing done
        assert sent[0][0] == "chat.postEphemeral" and (await status(a0))[0] == "pending"
        await mention("<@UBOT> dismiss lab scan", "100.0")
        assert await status(a0) == ("dismissed", "lab scan", None)
        assert sent[0][0] == "chat.postMessage" and sent[0][1]["thread_ts"] == "100.0"
        assert "Ana &lt;Lima&gt;" in sent[0][1]["text"] and "lab scan" in sent[0][1]["text"]
        async with AsyncSessionLocal() as db:  # recorded under the person's name
            log = (await db.execute(select(AuditLog).where(AuditLog.entity_type == "alert", AuditLog.entity_id == a0,
                                                           AuditLog.action == "alert_dismissed"))).scalars().first()
            assert log.user_id == uid
        await mention("<@UBOT> promote", "100.0")  # already dismissed: nothing changes
        assert "already dismissed" in sent[0][1]["text"] and (await status(a0))[0] == "dismissed"
        await mention("<@UBOT> promote", "100.1")
        st, _, case_id = await status(a1)
        assert st == "promoted" and case_id and "new case" in sent[0][1]["text"]
        await mention(f"<@UBOT> promote to #{case_id}", "100.2")
        assert await status(a2) == ("promoted", None, case_id)
        await mention("<@UBOT> dismiss", "100.3")  # another organization's alert, same channel and thread: not found
        assert sent[0][1]["text"] == slack_alerts.NO_ALERT and (await status(fid))[0] == "pending"
        await mention("<@UBOT> hello", "100.1")
        assert sent[0][1]["text"] == slack_alerts.USAGE
        async with AsyncSessionLocal() as db:
            assert await slack_alerts.pending_text(db, tid) == "No pending alerts. :sparkles:"
            text = await slack_alerts.pending_text(db, oid)
            assert f"#{fid}" in text and "foreign" in text
    finally:
        async with AsyncSessionLocal() as db:
            case_ids = select(Case.id).where(Case.tenant_id == tid).scalar_subquery()
            for model in (TimelineEvent, CaseTriageResult, Notification, CaseFollower):
                await db.execute(delete(model).where(model.case_id.in_(case_ids)))
            await db.execute(delete(Alert).where(Alert.id.in_([a0, a1, a2, fid])))
            await db.execute(delete(Case).where(Case.tenant_id == tid))
            await db.execute(delete(Tenant).where(Tenant.id.in_([tid, oid])))
            await db.execute(delete(User).where(User.id == uid))
            await db.commit()
        await engine.dispose()


def test_mention_triage(monkeypatch):
    asyncio.run(_scenario(monkeypatch))
