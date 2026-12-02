"""The case's playbook for the copilot: its tasks, the phase the case is in, what is open next.

Kept in code, not left to the model: which task is next, its real title and its link are computed here, and a
task the model names is checked against the case's own tasks before anything is proposed.
"""
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.case import Case
from app.models.case_task import CaseTask
from app.models.playbook import IR_PHASES, PlaybookTaskTemplate, PlaybookTemplate
from app.models.user import User

NEXT_TASKS = 3
_WORD = re.compile(r"[a-z0-9]{4,}")
_NEXT_ASK = re.compile(r"\bnext\b|\bwhat now\b|\bwhat should (?:i|we) do\b|\bwhere (?:do|should) (?:i|we) start\b", re.I)
_COMPLETE_ASK = re.compile(r"\b(?:complete[ds]?|mark|finish(?:ed)?|done|tick|check off|close)\b", re.I)
_APPLY_ASK = re.compile(r"\b(?:apply|use|start|add)\b.*\bplaybook\b", re.I)

GUIDE = (
    "- **Playbook**: when the context lists playbook tasks, work from them. For \"what next?\", answer with the "
    "next open tasks of the current phase and say what in the case already answers each one. Refer to a task by "
    "its label alone (\"Next: [T12].\"): the analyst sees the label as the task's title and a link. Never invent "
    "a task or a label. When a task is already answered by the case, offer to complete it with the "
    "`complete_task` action and the evidence; nothing is completed until the analyst confirms\n"
)


def is_next_ask(message: str) -> bool:
    return bool(_NEXT_ASK.search(message or ""))


async def load(db: AsyncSession, tenant_id: int, case: Case) -> Dict[str, Any]:
    """{"tasks": [...]} for a case with tasks, else {"suggested_playbook": {...}} when one of the organization's
    published playbooks matches the case, else {}."""
    rows = (await db.execute(
        select(CaseTask, func.coalesce(User.full_name, User.email))
        .outerjoin(User, User.id == CaseTask.assignee_id)
        .where(CaseTask.case_id == case.id, CaseTask.tenant_id == tenant_id)
        .order_by(CaseTask.order, CaseTask.id))).all()
    if rows:
        return {"tasks": [{"id": t.id, "phase": t.phase, "title": t.title, "status": t.status, "assignee": who,
                           "result": t.result} for t, who in rows]}
    templates = (await db.execute(
        select(PlaybookTemplate.id, PlaybookTemplate.name, PlaybookTemplate.category,
               func.count(PlaybookTaskTemplate.id))
        .outerjoin(PlaybookTaskTemplate, PlaybookTaskTemplate.template_id == PlaybookTemplate.id)
        .where(PlaybookTemplate.tenant_id == tenant_id, PlaybookTemplate.status == "published")
        .group_by(PlaybookTemplate.id).order_by(PlaybookTemplate.id))).all()
    best = best_playbook([{"id": i, "name": n, "category": c, "tasks": k} for i, n, c, k in templates],
                         case.title or "", case.description or "", case.tags or [])
    return {"suggested_playbook": best} if best else {}


def best_playbook(templates: List[dict], title: str, description: str, tags: List[str]) -> Optional[dict]:
    """The organization's playbook that fits the case best, or None. The incident category first (the same
    keywords AI triage uses); then, so playbooks an organization wrote itself are found too, the words of the
    playbook's name that the case's title or tags share."""
    from app.tasks.triage import best_matching_category  # lazy: tasks.triage imports the copilot module
    category = best_matching_category(title, description, tags)
    for t in templates:
        if category and t["category"] == category:
            return t
    # ponytail: plain shared words, no stemming. Move to the text search precedents use if this misses often.
    said = set(_WORD.findall(" ".join([title, *tags]).lower()))
    scored = [(len(said & set(_WORD.findall(f"{t['name']} {t['category']}".lower())) - {"playbook", "response", "incident"}), t)
              for t in templates]
    score, top = max(scored, key=lambda s: s[0], default=(0, None))
    return top if score else None


def current_phase(tasks: List[dict]) -> Optional[str]:
    """The first phase, in response order, that still has an open task."""
    open_phases = {t["phase"] for t in tasks if t["status"] != "done"}
    return next((p for p in [*IR_PHASES, *sorted(open_phases - set(IR_PHASES))] if p in open_phases), None)


def next_tasks(tasks: List[dict], limit: int = NEXT_TASKS) -> List[dict]:
    phase = current_phase(tasks)
    return [t for t in tasks if t["phase"] == phase and t["status"] != "done"][:limit]


def format_tasks(context: Dict[str, Any]) -> str:
    """The playbook section of the case context, or "" when the case has neither tasks nor a matching playbook."""
    tasks = context.get("tasks") or []
    if not tasks:
        p = context.get("suggested_playbook")
        return (f"\nPlaybook: none applied to this case. The organization's playbook that fits best: "
                f"\"{p['name']}\" ({p['tasks']} tasks). Suggest applying it.") if p else ""
    done = sum(t["status"] == "done" for t in tasks)
    phase = current_phase(tasks)
    lines = [f"\nPlaybook tasks ({done} of {len(tasks)} done; current phase: {(phase or 'all done').replace('_', ' ')}):"]
    for t in tasks:
        who = f", assigned to {t['assignee']}" if t.get("assignee") else ""
        found = f" — result: {str(t['result'])[:200]}" if t.get("result") else ""
        lines.append(f"  [T{t['id']}] {t['phase'].replace('_', ' ')}, {'done' if t['status'] == 'done' else 'open'}{who}: "
                     f"{str(t['title'])[:200]}{found}")
    nxt = next_tasks(tasks)
    if nxt:
        lines.append("Next open tasks: " + ", ".join(f"[T{t['id']}]" for t in nxt))
    return "\n".join(lines)


def next_line(context: Dict[str, Any]) -> str:
    """One markdown line naming the next open tasks with links, written by code so the titles and links are
    always real. "" when there is nothing to say."""
    tasks, case_id = context.get("tasks") or [], context.get("case_id")
    nxt = next_tasks(tasks)
    if nxt:
        items = "; ".join(f"[{t['title']}](/cases/{case_id}#task-{t['id']})"
                          + (f" (assigned to {t['assignee']})" if t.get("assignee") else "") for t in nxt)
        return f"**Next in the playbook** ({current_phase(tasks).replace('_', ' ')}): {items}"
    if tasks:
        return "**Playbook**: every task is done."
    p = context.get("suggested_playbook")
    return f"**Playbook**: none applied yet. **{p['name']}** fits this case best ({p['tasks']} tasks)." if p else ""


def find_task(context: Dict[str, Any], ref: Any) -> Optional[dict]:
    """The case's open task a model or an analyst referred to: by id or label ("T12", 12), else by title."""
    tasks = [t for t in context.get("tasks") or [] if t["status"] != "done"]
    m = re.fullmatch(r"\[?T?(\d+)\]?", str(ref or "").strip(), re.I)
    if m:
        return next((t for t in tasks if t["id"] == int(m.group(1))), None)
    said = str(ref or "").strip().lower()
    if not said:
        return None
    exact = [t for t in tasks if t["title"].lower() in said or said in t["title"].lower()]
    if len(exact) == 1:
        return exact[0]
    words = set(_WORD.findall(said))
    scored = sorted(((len(words & set(_WORD.findall(t["title"].lower()))), t) for t in tasks), key=lambda s: -s[0])
    # Two shared words, and clearly more than the runner-up: an ambiguous reference completes nothing.
    if scored and scored[0][0] >= 2 and (len(scored) == 1 or scored[0][0] > scored[1][0]):
        return scored[0][1]
    return None


def complete_action(task: dict, evidence: str = "") -> dict:
    return {"type": "complete_task", "summary": f"Complete the task: {task['title']}",
            "params": {"task_id": task["id"], "title": task["title"], "evidence": (evidence or "").strip()[:2000]}}


def action_from_words(message: str, context: Dict[str, Any]) -> Optional[dict]:
    """The playbook action the analyst's own words ask for, if any: completing a task they name, or applying
    the suggested playbook."""
    if _COMPLETE_ASK.search(message or "") and re.search(r"\btask\b", message or "", re.I):
        task = find_task(context, re.sub(_COMPLETE_ASK, " ", re.sub(r"\b(?:the|task|as|is|it)\b", " ", message, flags=re.I)))
        if task:
            return complete_action(task)
    p = context.get("suggested_playbook")
    if p and not context.get("tasks") and _APPLY_ASK.search(message or ""):
        return apply_action(p)
    return None


def apply_action(p: dict) -> dict:
    return {"type": "apply_playbook", "summary": f"Apply the playbook “{p['name']}” ({p['tasks']} tasks)",
            "params": {"template_id": p["id"], "name": p["name"]}}


def check_action(action: Optional[dict], context: Dict[str, Any]) -> Optional[dict]:
    """A model-proposed playbook action, kept only when it names one of this case's open tasks (complete_task)
    or the playbook code suggested (apply_playbook); any other action passes through untouched."""
    kind = (action or {}).get("type")
    params = (action or {}).get("params") or {}
    if kind == "complete_task":
        task = find_task(context, params.get("task_id") or params.get("task") or params.get("title"))
        return complete_action(task, str(params.get("evidence") or "")) if task else None
    if kind == "apply_playbook":
        p = context.get("suggested_playbook")
        return apply_action(p) if p and not context.get("tasks") else None
    return action
