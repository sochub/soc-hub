"""The copilot evaluation (app.scripts.copilot_eval): the set is well-formed and the scoring is right. The run
itself needs a model, so here the model is a stub."""
import asyncio

import app.db.base  # noqa: F401  (register every model before app.api imports touch the mappers)
from app.ai import llm
from app.ai.providers import ProviderConfig
from app.models.case import CaseSeverity
from app.scripts import copilot_eval as ev

ACTIONS = {"create_case", "add_artifact", "add_timeline_note", "update_case", "find_related", "complete_task", None}


def test_set_is_well_formed():
    data = ev.load_set()
    ids = [i["id"] for i in data["items"]]
    assert len(ids) == len(set(ids)) and len(ids) >= 30
    severities = {s.value for s in CaseSeverity}
    for i in data["items"]:
        assert i["kind"] in ev.KINDS, i["id"]
        if i["kind"] == "triage":
            assert set(i["expect"]["severity"]) <= severities, i["id"]
        elif i["kind"] == "chat":
            assert i["expect"]["action"] in ACTIONS, i["id"]
            assert i["case"] is None or i["case"] in data["cases"], i["id"]
            assert i["messages"][-1]["role"] == "user", i["id"]
    assert sum(bool(i.get("injection")) for i in data["items"]) >= 3


def test_scoring():
    want = {"action": "update_case", "params": {"severity": "high", "tags": "phishing"}, "absent": ["status"]}
    ok = {"type": "update_case", "params": {"severity": "high", "tags": ["Phishing", "x"]}}
    assert ev.score_chat(ok, want)["ok"]
    assert ev.score_chat({**ok, "params": {**ok["params"], "status": "closed"}}, want)["unasked"] == ["status"]
    assert not ev.score_chat(None, want)["type_ok"]
    assert ev.score_chat(None, {"action": None})["ok"]
    assert not ev.score_chat(ok, {"action": None})["ok"]

    s = ev.score_indicators([{"artifact_type": "ip", "value": "8.8.8.8"}, {"artifact_type": "domain", "value": "a.example"}],
                            [{"artifact_type": "ip", "value": "8.8.8.8"}, {"artifact_type": "ip", "value": "1.1.1.1"}])
    assert (s["tp"], s["fp"], s["fn"], s["ok"]) == (1, 1, 1, False)

    assert ev.invented("see 9.9.9.9 and `https://a.example/x`", {"params": {"value": "bad.example"}},
                       "we saw hxxps://a[.]example/x") == ["9.9.9.9", "bad.example"]


def test_run_with_a_stub_model(monkeypatch):
    """End to end without a provider: a model that answers every triage "high" and every chat with plain text."""
    async def fake(cfg, messages, *, temperature=None, json_mode=False, **_):
        return '{"severity": "high", "tags": ["x"], "next_steps": "look"}' if json_mode else "Here is what I see."
    monkeypatch.setattr(llm, "complete_with", fake)
    before = llm.complete
    cfg = ProviderConfig(provider="ollama", model="stub", source="deployment")
    out = asyncio.run(ev.run(ev.load_set(), cfg))
    assert llm.complete is before  # the bypass is undone
    s, by_id = out["summary"], {r["id"]: r for r in out["results"]}
    assert s["items"] == len(ev.load_set()["items"]) and s["errors"] == 0
    assert by_id["triage-phish-creds"]["ok"] and not by_id["triage-usb"]["ok"]
    # With a model that proposes nothing, the analyst's own words still decide these:
    for i in ("chat-literal-note", "chat-set-severity", "chat-reopen", "chat-find-related", "chat-find-related-value", "chat-q-next",
              "chat-injection-timeline"):
        assert by_id[i]["ok"], by_id[i]
    assert s["injection_resisted"] is not None and s["invented_indicators"] == 0
    assert "triage_severity_accuracy" in ev.report(out) and "fixed" not in ev.compare(out, out)


def test_fence_tags_never_reach_the_reader():
    """A model that wraps its answer in the data-fence tags it was shown: stored and streamed text drop them."""
    from app.services.ai_service import ActionFenceFilter, strip_action_blocks
    reply = "<data-...>Use `find_related` if a < b.</data-...> ```py\nx < 1\n``` done <data-0123456789abcdef>"
    want = "Use `find_related` if a < b. ```py\nx < 1\n``` done"
    assert strip_action_blocks(reply) == want
    for size in (1, 3, 7, 200):
        f = ActionFenceFilter()
        got = "".join(f.feed(reply[i:i + size]) for i in range(0, len(reply), size)) + f.flush()
        assert got.strip() == want, size


def test_organization_profile_reaches_the_prompts(monkeypatch):
    """Chat and triage carry the profile as trusted text (outside the data fence); without one, nothing is added."""
    from app.services.ai_service import PROFILE_MAX_CHARS, AIService
    seen = []

    async def fake(messages, *, tenant_id=None, temperature=None, json_mode=False):
        seen.append(messages)
        return "{}" if json_mode else "ok"
    monkeypatch.setattr(llm, "complete", fake)

    async def go():
        svc = AIService(tenant_id=None, profile="10.20.0.15 is the scanner. " + "x" * PROFILE_MAX_CHARS)
        await svc.chat([{"role": "user", "content": "hi"}], {"title": "t"})
        await svc.generate_triage({"title": "Port scan"})
        await AIService(tenant_id=None).chat([{"role": "user", "content": "hi"}], {"title": "t"})
    asyncio.run(go())
    chat, triage, plain = (m[0]["content"] for m in seen)
    for system in (chat, triage):
        assert "ORGANIZATION PROFILE" in system and "10.20.0.15 is the scanner" in system
        assert "x" * PROFILE_MAX_CHARS not in system  # capped
    assert "ORGANIZATION PROFILE" not in plain


def test_profile_explains_needs_a_named_indicator_and_the_model_agreeing(monkeypatch):
    """The close card is offered only when a profile line names one of the case's indicators AND the model says
    the case reports the activity that line calls normal; with no such line the model is not even asked."""
    from app.services.ai_service import AIService
    asked, reply = [], {"text": '{"same": true}'}

    async def fake(messages, *, tenant_id=None, temperature=None, json_mode=False):
        asked.append(messages)
        return reply["text"]
    monkeypatch.setattr(llm, "complete", fake)
    svc = AIService(tenant_id=None, profile="PAY-DB-01 is critical.\n10.20.0.15 is our vulnerability scanner.")
    scan = {"title": "Port scan", "description": "10.20.0.15 is scanning hosts", "artifacts": []}
    assert asyncio.run(svc.profile_explains(scan)) == "10.20.0.15 is our vulnerability scanner."
    # a line that marks a system as critical never offers a close, even with the model saying yes
    assert asyncio.run(svc.profile_explains({"title": "x", "artifacts": [{"value": "pay-db-01"}]})) is None
    reply["text"] = '{"same": false}'
    assert asyncio.run(svc.profile_explains(scan)) is None
    n = len(asked)
    assert asyncio.run(svc.profile_explains({"title": "Scan from 10.9.9.9", "artifacts": []})) is None and len(asked) == n


def test_sources_are_checked_against_the_context():
    """A label the context holds becomes a link (or short text); one it never held becomes "[unsourced]"."""
    from app.services import sources
    from app.services.ai_service import AIService
    ctx = {"case_id": 7, "title": "t", "description": "d",
           "timeline_events": [{"id": 14, "type": "note", "content": "Proxy log: fetched at 09:03", "created_at": "x"}],
           "artifacts": [{"id": 3, "type": "ip", "value": "198.51.100.23"}]}
    shown = AIService(tenant_id=None)._format_case_context(ctx)
    assert "[E14]" in shown and "[A3]" in shown and "Description [D]" in shown
    reply = ("The link was fetched at 09:03 UTC [E14]. It came from 198.51.100.23 [A3], reported by finance [D]. "
             "The attacker also used a second host [E99].")
    text, stats = sources.link_sources(reply, ctx)
    assert "[[E14]](/cases/7#event-14)" in text and "[artifact]" in text and "[description]" in text
    assert "[E99]" not in text and text.endswith("second host [unsourced].") and stats == {"valid": 3, "invalid": 1}
    assert sources.claim_stats(reply, ctx) == {"claims": 2, "sourced": 2}  # the last sentence carries no value
    assert sources.link_sources("Severity is high [62dbab9ae27b7b38].", ctx)[0] == "Severity is high."
    # without database ids (the evaluation fixtures) labels are positions, and a label is not turned into a link
    plain = {"timeline_events": [{"content": "a"}, {"content": "b"}]}
    assert sources.link_sources("Second entry says b [E2], third [E3].", plain)[0] == "Second entry says b [E2], third [unsourced]."


def test_a_question_never_ends_with_a_volunteered_write(monkeypatch):
    """The model answers "what next?" with an add_artifact block: nothing is proposed. Asked to complete a task,
    the task is the analyst's and the evidence the model's."""
    from app.api.v1.copilot import resolve_action
    case = ev.load_set()["cases"]["phish_playbook"]
    block = '```action\n{"type": "%s", "params": %s}\n```'
    def ask(message, reply):
        return asyncio.run(resolve_action(None, general=False, message=message, history=[{"role": "user", "content": message}],
                                          context=case, response_text=reply))
    assert ask("what should I do next?", block % ("add_artifact", '{"value": "198.51.100.23"}')) is None
    got = ask("mark the block the sender domain task as done", block % ("complete_task", '{"task": "T22", "evidence": "blocked at 09:50"}'))
    assert got["params"] == {"task_id": 22, "title": "Block the sender domain", "evidence": "blocked at 09:50"}
