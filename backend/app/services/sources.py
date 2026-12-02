"""Sources behind the copilot's claims.

Every timeline entry and artifact in the case context carries a label ([E12], [A3]; [D] is the description). The
model is told to end each factual sentence with the labels it drew on. Before a reply is shown, link_sources checks
each label against what the context really held: a real one becomes a link to the entry, an invented one becomes
"[unsourced]". The check is here, in code: the model's word that a source exists is never taken.
"""
import re
from typing import Any, Dict, List, Tuple

_LABEL = re.compile(r"\[(?:(E|A|T)(\d+)|(D))\]")
_FENCE_ID = re.compile(r"\s*\[[0-9a-f]{16}\]")  # the data fence's tag, mistaken for a label
UNSOURCED = "[unsourced]"
# ponytail: a "claim" is a sentence or bullet of at least 30 characters that carries a digit or a quoted value.
# Good enough to compare runs of the evaluation; it is not a parser of what a claim is.
_CLAIM = re.compile(r"[^.!?\n]{30,}[.!?]?(?:\s*\[[^\]\n]{1,40}\](?:\([^)\n]*\))?)*")

GUIDE = (
    "- **Sources**: entries in the context carry a label: `[E12]` a timeline entry, `[A3]` an artifact, `[D]` the "
    "description. End every sentence that states a fact from the case with the label(s) it came from, copied "
    "exactly (\"The link was fetched at 09:03 UTC [E14].\"). Never write a label that is not in the context. A "
    "sentence that is your own judgement, not something the case states, says so (\"Assessment: ...\"). When the "
    "case does not say, write \"unknown\" rather than guessing\n"
)


REMINDER = (
    "\nSources are required. Each sentence that repeats a fact from the context above ends with the bracketed "
    "label of the line it came from, for example: \"The host was isolated at 14:25 [E3].\" or \"The link is "
    "`https://x.example/a` [A2].\" Use only labels that appear above. Advice and your own judgement carry no label."
)


def label(kind: str, item: Dict[str, Any], index: int) -> str:
    """The label of the index-th event ("E") or artifact ("A"): its database id, or its position without one."""
    return f"{kind}{item.get('id') or index + 1}"


def known_labels(context: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """{label: the entry} for everything a reply about this context may cite."""
    out: Dict[str, Dict[str, Any]] = {"D": {}} if context.get("description") else {}
    for kind, key in (("E", "timeline_events"), ("A", "artifacts")):
        for i, item in enumerate(context.get(key) or []):
            out[label(kind, item, i)] = item
    for task in context.get("tasks") or []:  # playbook tasks: [T12] is shown as the task's title, linked
        out[f"T{task['id']}"] = task
    return out


def link_sources(text: str, context: Dict[str, Any]) -> Tuple[str, Dict[str, int]]:
    """(the reply with each label checked, {"valid": n, "invalid": n}). A timeline label of a stored entry becomes
    a link that opens it; artifact and description labels stay as short text; a label the context never had
    becomes "[unsourced]"."""
    known, case_id = known_labels(context or {}), (context or {}).get("case_id")
    stats = {"valid": 0, "invalid": 0}

    def swap(m: re.Match) -> str:
        key = "D" if m.group(3) else m.group(1) + m.group(2)
        if key not in known:
            stats["invalid"] += 1
            return UNSOURCED
        stats["valid"] += 1
        if key == "D":
            return "[description]"
        if key[0] == "A":
            return "[artifact]"
        if key[0] == "T":
            return f"[{known[key]['title']}](/cases/{case_id}#task-{known[key]['id']})"
        entry_id = known[key].get("id")
        return f"[[{key}]](/cases/{case_id}#event-{entry_id})" if case_id and entry_id else f"[{key}]"
    return _LABEL.sub(swap, _FENCE_ID.sub("", text or "")), stats


def claim_stats(text: str, context: Dict[str, Any]) -> Dict[str, int]:
    """For the evaluation: how many sentence-sized claims a raw reply makes and how many carry a valid source."""
    known = known_labels(context or {})
    # A fact repeated from the case almost always carries a value: a time, a count, an address, a quoted name.
    claims: List[str] = [c for c in _CLAIM.findall(text or "")
                         if not c.lstrip().startswith(("#", "```")) and re.search(r"\d|`", _LABEL.sub("", c))]
    sourced = sum(any(("D" if m.group(3) else m.group(1) + m.group(2)) in known for m in _LABEL.finditer(c)) for c in claims)
    return {"claims": len(claims), "sourced": sourced}
