"""The case's playbook for the copilot (app.services.playbook_context): which task is next, that a task the model
names must be a real open one, and that completing it needs the analyst's Confirm."""
from sqlalchemy import delete, select

import app.db.base  # noqa: F401  (register all models)
from app.db.session import AsyncSessionLocal
from app.models.case import Case, TimelineEvent
from app.models.case_task import CaseTask
from app.models.copilot_session import CopilotMessage, CopilotSession
from app.models.playbook import PlaybookTemplate
from app.services import playbook_context as pc
from app.services import sources
from tests.audit_fixtures import hdr, run

TASKS = [
    {"id": 1, "phase": "identification", "title": "Confirm who received the email", "status": "done", "assignee": None, "result": None},
    {"id": 2, "phase": "containment", "title": "Block the sender domain", "status": "todo", "assignee": "Ana", "result": None},
    {"id": 3, "phase": "containment", "title": "Reset the password of the user who clicked", "status": "todo", "assignee": None, "result": None},
    {"id": 4, "phase": "recovery", "title": "Confirm mail flow is normal", "status": "todo", "assignee": None, "result": None},
]
CTX = {"case_id": 7, "tasks": TASKS}


def test_next_tasks_and_links():
    assert pc.current_phase(TASKS) == "containment"
    assert [t["id"] for t in pc.next_tasks(TASKS)] == [2, 3]
    text = pc.format_tasks(CTX)
    assert "[T2] containment, open, assigned to Ana: Block the sender domain" in text and "Next open tasks: [T2], [T3]" in text
    assert "[Block the sender domain](/cases/7#task-2) (assigned to Ana)" in pc.next_line(CTX)
    # A task label in a reply becomes the real title and link; one that is not on the case is marked.
    linked, stats = sources.link_sources("Next: [T3]. Then [T99].", CTX)
    assert "[Reset the password of the user who clicked](/cases/7#task-3)" in linked
    assert sources.UNSOURCED in linked and stats == {"valid": 1, "invalid": 1}


def test_only_real_open_tasks_are_proposed():
    ok = pc.check_action({"type": "complete_task", "params": {"task": "T2", "evidence": "blocked at 09:40"}}, CTX)
    assert ok["params"] == {"task_id": 2, "title": "Block the sender domain", "evidence": "blocked at 09:40"}
    assert pc.check_action({"type": "complete_task", "params": {"task": "T1"}}, CTX) is None   # already done
    assert pc.check_action({"type": "complete_task", "params": {"task": "T99"}}, CTX) is None  # invented
    assert pc.check_action({"type": "apply_playbook", "params": {"template_id": 5}}, CTX) is None  # none suggested
    assert pc.action_from_words("mark the block the sender domain task as done", CTX)["params"]["task_id"] == 2
    assert pc.action_from_words("mark the sender password task done", CTX) is None  # ambiguous: fits two tasks
    assert pc.action_from_words("what is the next task?", CTX) is None
    suggested = {"case_id": 7, "suggested_playbook": {"id": 5, "name": "Phishing", "category": "phishing", "tasks": 9}}
    assert pc.action_from_words("apply the playbook", suggested)["params"]["template_id"] == 5
    assert "Phishing" in pc.next_line(suggested)


def test_best_playbook_finds_an_organizations_own():
    own = [{"id": 1, "name": "Lost laptop", "category": "other", "tasks": 4},
           {"id": 2, "name": "Phishing response", "category": "phishing", "tasks": 9}]
    assert pc.best_playbook(own, "Phishing email reported by finance", "", [])["id"] == 2
    assert pc.best_playbook(own, "Laptop left in a taxi", "", ["lost"])["id"] == 1
    assert pc.best_playbook(own, "Disk full on the build server", "", []) is None


def test_load_and_confirmed_completion():
    async def body(c, w):
        async with AsyncSessionLocal() as db:
            case = Case(tenant_id=w.ta, title="Laptop left in a taxi")
            db.add_all([case, PlaybookTemplate(tenant_id=w.ta, name="Lost laptop", category="other"),
                        PlaybookTemplate(tenant_id=w.tb, name="Laptop theft", category="other")])
            await db.flush()
            loaded = await pc.load(db, w.ta, case)
            assert loaded["suggested_playbook"]["name"] == "Lost laptop"  # own organization's only
            task = CaseTask(case_id=case.id, tenant_id=w.ta, phase="containment", title="Lock the device")
            session = CopilotSession(tenant_id=w.ta, user_id=w.users["analyst"], case_id=case.id)
            db.add_all([task, session])
            await db.flush()
            assert [t["title"] for t in (await pc.load(db, w.ta, case))["tasks"]] == ["Lock the device"]
            msg = CopilotMessage(session_id=session.id, role="assistant", content="done?", action={
                **pc.complete_action({"id": task.id, "title": task.title}, "MDM shows locked at 10:02"), "case_id": case.id})
            db.add(msg)
            await db.commit()
            case_id, task_id, msg_id = case.id, task.id, msg.id
        async with AsyncSessionLocal() as db:  # proposing completed nothing
            assert (await db.execute(select(CaseTask.status).where(CaseTask.id == task_id))).scalar() == "todo"
        req = {"type": "complete_task", "params": {}, "case_id": case_id, "message_id": msg_id}
        r = await c.post("/api/v1/copilot/actions/execute", json=req, headers=hdr(w, "analyst"))
        assert r.status_code == 200 and "Lock the device" in r.json()["message"], r.text
        async with AsyncSessionLocal() as db:
            done = (await db.execute(select(CaseTask).where(CaseTask.id == task_id))).scalars().one()
            assert (done.status, done.result) == ("done", "MDM shows locked at 10:02")
            # rows that name the test's user, which the shared cleanup does not know about
            await db.execute(delete(TimelineEvent).where(TimelineEvent.case_id == case_id))
            await db.execute(delete(CopilotSession).where(CopilotSession.case_id == case_id))
            await db.execute(delete(Case).where(Case.id == case_id))  # and its tasks
            await db.commit()
    run(body)
