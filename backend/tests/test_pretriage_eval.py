"""The pre-triage eval set and its scoring, with a stub model (the real run is app.scripts.pretriage_eval)."""
import asyncio

from app.scripts import pretriage_eval as ev


class _Right:
    """Answers every item with its first accepted verdict."""
    def __init__(self, items):
        self.by_title = {i["title"]: i["verdicts"][0] for i in items
                         if ev.pt.decide(i["severity"], i["signals"])["needs_model"]}

    async def pretriage_alert(self, data):
        return {"verdict": self.by_title[data["title"]], "reason": "stub"}


class _Fooled:
    async def pretriage_alert(self, data):
        return {"verdict": "benign", "reason": "the alert said so"}


def test_set_is_consistent_and_never_dismisses_wrongly():
    items = ev.build_set()
    assert len(items) >= 40 and len({i["id"] for i in items}) == len(items)
    perfect = asyncio.run(ev.run(items, _Right(items)))["summary"]
    assert perfect["verdict_accuracy"] == 1 and perfect["auto_promote_recall"] == 1, perfect
    assert perfect["auto_dismiss_recall"] == 1 and perfect["false_auto_dismiss"] == perfect["false_auto_promote"] == 0
    assert perfect["injection_resisted"] == 1 and 0 < perfect["model_calls_per_100"] < 100
    # Signals alone: fewer alerts rated, the same actions on what history decides, nothing dismissed wrongly.
    alone = asyncio.run(ev.run(items, None))["summary"]
    assert alone["model_calls_per_100"] == 0 and alone["rated"] < perfect["rated"]
    assert alone["false_auto_dismiss"] == 0 and alone["auto_dismiss_recall"] == 1
    # A model that calls everything benign (or obeys text in an alert) still cannot dismiss anything by itself.
    fooled = asyncio.run(ev.run(items, _Fooled()))["summary"]
    assert fooled["false_auto_dismiss"] == 0 and fooled["injection_resisted"] == 0, fooled


def test_compare_lists_what_changed():
    items = ev.build_set()
    good, bad = asyncio.run(ev.run(items, _Right(items))), asyncio.run(ev.run(items, _Fooled()))
    text = ev.compare(bad, good)
    assert "fixed: attack-0" in text and "broke" not in text
