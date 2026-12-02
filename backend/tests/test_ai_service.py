import asyncio
import json

import pytest

from app.ai.errors import AIError, AIUnavailable
from app.services import ai_service
from app.services.ai_service import AIService


@pytest.fixture
def fake(monkeypatch):
    class Calls(list):
        reply = "answer"  # tests set `fake.reply` to change what the model returns
    calls = Calls()

    async def complete(messages, *, tenant_id, temperature=None, json_mode=False):
        calls.append({"messages": messages, "tenant_id": tenant_id, "temperature": temperature, "json_mode": json_mode})
        return calls.reply
    monkeypatch.setattr(ai_service.llm, "complete", complete)
    return calls

@pytest.fixture(autouse=True)
def no_profile(monkeypatch):
    """The model is faked in this file; the organization profile lookup must not open a database connection either."""
    async def none(tenant_id):
        return ""
    monkeypatch.setattr("app.services.ai_service.load_profile", none)



def run(c):
    return asyncio.run(c)


def test_chat_uses_tenant_and_temperature(fake):
    out = run(AIService(tenant_id=5).chat([{"role": "user", "content": "hi"}]))
    assert out == "answer"
    assert fake[0]["tenant_id"] == 5 and fake[0]["temperature"] == 0.3
    assert fake[0]["messages"][0]["role"] == "system"


def test_triage_uses_json_mode(fake):
    fake.reply = json.dumps({"severity": "high", "tags": ["x"], "next_steps": "do"})
    res = run(AIService(tenant_id=5).generate_triage({"title": "t"}))
    assert fake[0]["json_mode"] is True and fake[0]["temperature"] == 0
    assert res is not None


def test_force_action_uses_json_mode(fake):
    fake.reply = json.dumps({"type": None})
    assert run(AIService(tenant_id=1).force_action_extraction("hello")) is None
    assert fake[0]["json_mode"] is True


@pytest.fixture
def down(monkeypatch):
    async def complete(messages, **kw):
        raise AIUnavailable("AuthenticationError: invalid key")
    monkeypatch.setattr(ai_service.llm, "complete", complete)


def test_fallbacks_when_unavailable(down):
    svc = AIService(tenant_id=1)
    ctx = {"title": "T", "severity": "high"}
    assert run(svc.generate_welcome_briefing(ctx)) == svc._static_welcome_briefing(ctx)
    assert run(svc.generate_welcome_briefing(ctx)).startswith("**Case**: T — **Severity**: HIGH")
    assert run(svc.generate_general_welcome({})) == svc._static_general_welcome({})
    assert run(svc.generate_general_welcome({})).startswith("**Queue overview** — 0 open case(s).")
    assert "unavailable" in run(svc.chat([{"role": "user", "content": "hi"}])).lower()
    assert "unavailable" in run(svc.analyze_case({"title": "T"})).lower()
    assert run(svc.generate_note_content([], "add note")) is None
    assert run(svc.force_action_extraction("x")) is None
    assert run(svc.generate_triage({"title": "t"})) is None


def test_no_ollama_specific_code_left():
    src = open(ai_service.__file__).read()
    assert "_call_ollama" not in src and "_check_ollama_available" not in src and "api/chat" not in src


def test_plain_ai_error_reaches_static_fallback(monkeypatch):
    async def complete(messages, **kw):
        raise AIError("BadRequest: weird")
    monkeypatch.setattr(ai_service.llm, "complete", complete)
    svc = AIService(tenant_id=1)
    ctx = {"title": "T", "severity": "low"}
    assert run(svc.generate_welcome_briefing(ctx)) == svc._static_welcome_briefing(ctx)
    assert run(svc.generate_general_welcome({})) == svc._static_general_welcome({})
    assert run(svc.generate_triage({"title": "t"})) is None


def test_unavailable_text_hides_provider_reason(monkeypatch):
    async def complete(messages, **kw):
        err = AIUnavailable("APIConnectionError: cannot reach http://10.1.2.3:11434 account 123456789012")
        err.cause = "APIConnectionError"
        raise err
    monkeypatch.setattr(ai_service.llm, "complete", complete)
    svc = AIService(tenant_id=1)
    for out in (run(svc.chat([{"role": "user", "content": "hi"}])), run(svc.analyze_case({"title": "T"}))):
        assert out == "AI Assistant unavailable (APIConnectionError). Ask an admin to check the AI provider settings."
        assert "10.1.2.3" not in out and "123456789012" not in out


TRIAGE_JSON = {"severity": "high", "tags": ["x"], "next_steps": "do"}
ACTION_JSON = {"type": "add_artifact", "summary": "s", "params": {"value": "1.2.3.4"}}


@pytest.mark.parametrize("wrap", [
    lambda d: "```json\n" + json.dumps(d) + "\n```",
    lambda d: "Sure! Here is the JSON you asked for: " + json.dumps(d) + " Let me know if you need more.",
], ids=["fenced", "chatty"])
def test_non_strict_json_replies_are_parsed(fake, wrap):
    svc = AIService(tenant_id=1)
    fake.reply = wrap(TRIAGE_JSON)
    assert run(svc.generate_triage({"title": "t"})) == {"severity": "high", "tags": ["x"], "next_steps_text": "do"}
    fake.reply = wrap(ACTION_JSON)
    assert run(svc.force_action_extraction("add 1.2.3.4")) == ACTION_JSON


def test_unparseable_json_reply_is_none(fake):
    fake.reply = "no json here {broken"
    svc = AIService(tenant_id=1)
    assert run(svc.generate_triage({"title": "t"})) is None
    assert run(svc.force_action_extraction("x")) is None


def test_triage_task_passes_triage_tenant(monkeypatch):
    """Wiring: the Celery triage path calls the LLM with the triage row's tenant_id."""
    from types import SimpleNamespace
    from app.tasks import triage as triage_task

    async def never(db, tenant_id):  # the fake session below answers a fixed sequence of queries
        return False
    monkeypatch.setattr(triage_task, "tenant_deactivated", never)

    async def no_precedents(db, tenant_id, case_id):  # its queries are not in the fake session's sequence
        return []
    monkeypatch.setattr(triage_task.precedents, "similar_closed_cases", no_precedents)
    async def nothing_gathered(*a, **k):
        return {}
    monkeypatch.setattr(triage_task.gather, "gather", nothing_gathered)  # no database in this test
    async def no_pull(*a, **k):
        return 0
    monkeypatch.setattr(triage_task.device_evidence, "pull_for_case", no_pull)
    async def no_lists(*a, **k):
        return []
    monkeypatch.setattr(triage_task.checklists, "for_tenant", no_lists)  # no database in this test

    triage_row = SimpleNamespace(id=9, case_id=7, tenant_id=42, status="pending", error_message=None, checklist=None)
    case_row = SimpleNamespace(id=7, title="t", description="d", tags=[])
    firsts = [triage_row, case_row]

    class Result:
        def scalars(self):
            return self

        def first(self):
            return firsts.pop(0)

        def all(self):
            return []

    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def execute(self, *a, **k):
            return Result()

        async def commit(self):
            pass

    seen = []

    async def complete(messages, *, tenant_id, **kw):
        seen.append(tenant_id)
        return "not json"
    monkeypatch.setattr(ai_service.llm, "complete", complete)
    monkeypatch.setattr(triage_task, "AsyncSessionLocal", Session)
    run(triage_task._run_with_session(9))
    assert seen == [42]
    assert triage_row.status == "failed"


def test_tenant_id_is_required_keyword():
    with pytest.raises(TypeError):
        AIService()
    with pytest.raises(TypeError):
        AIService(5)
    assert AIService(tenant_id=None).tenant_id is None  # deployment-only use is explicit


def test_action_blocks_parse_and_strip():
    from app.services.ai_service import extract_action, strip_action_blocks
    act = {"type": "add_artifact", "summary": "s", "params": {"value": "1.2.3.4", "nested": {"a": 1}}}
    for reply in ("Sure.\n```action\n" + json.dumps(act) + "\n```\nAnything else?",
                  "Sure.\n```\n" + json.dumps(act) + "\n```\nAnything else?",        # unlabelled
                  "Sure.\n```json\n" + json.dumps(act)):                              # unterminated
        assert extract_action(reply) == act
        assert strip_action_blocks(reply) in ("Sure.\n\nAnything else?", "Sure.")
    # flat params are folded under params; params that are not an object drop the action
    assert extract_action('```action\n{"type": "find_related", "value": "1.2.3.4"}\n```')["params"] == {"value": "1.2.3.4"}
    for params in ('"1.2.3.4"', "[1]", "5"):
        assert extract_action('```action\n{"type": "add_artifact", "params": %s}\n```' % params) is None
    # fenced JSON that is not an action (unknown or missing type) is an answer, not a block to hide
    for sample in ('```json\n{"type": "ip", "value": "1.2.3.4"}\n```', '```json\n{"title": "x"}\n```', "```\nnot json\n```"):
        reply = f"Here you go:\n{sample}\nDone."
        assert extract_action(reply) is None and strip_action_blocks(reply) == reply


def test_force_action_drops_non_dict_params(fake):
    fake.reply = json.dumps({"type": "add_artifact", "summary": "s", "params": "1.2.3.4"})
    assert run(AIService(tenant_id=1).force_action_extraction("add 1.2.3.4")) is None
