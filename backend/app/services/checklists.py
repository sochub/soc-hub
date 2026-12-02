"""Investigation checklists: the questions that must be answered for an incident type before a verdict means much.

Built-in lists ship with the product; an organization can replace them with its own (tenants.checklists, edited as
plain text). AI triage answers each question with evidence from the case or "unknown", and an analyst can add the
same questions to a case as tasks, so the list is useful with AI turned off.
"""
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

MAX_TYPES, MAX_QUESTIONS, MAX_CHARS = 20, 12, 12_000

BUILTIN_TEXT = """\
## Phishing
keywords: phish, malicious link, suspicious email, credential harvest, invoice
- Who else received the message?
- Did anyone open the link or the attachment?
- Did anyone enter credentials or approve a sign-in prompt?
- Was a session, mail rule or forwarding address created afterwards?

## Stolen credentials
keywords: credential, password, account takeover, suspicious login, sign-in, brute force, mfa, impossible travel
- Where did the sign-in come from (address, country, device)?
- Is that source new for this account?
- What was accessed after the sign-in?
- Was MFA passed, bypassed or not required?

## Malware
keywords: malware, trojan, virus, backdoor, ransomware, infection, executable, beacon
- How did the file arrive?
- Did it run?
- Did it persist (service, scheduled task, startup item)?
- Did it talk to anything on the network?
- Which other hosts have the same file?

## Data exposure
keywords: exfiltrat, data leak, exposure, exposed, public bucket, large upload, shared externally
- What data was exposed, and how sensitive is it?
- Who could reach it, and for how long?
- Is there evidence it was actually accessed or copied?
- Is the exposure closed now?

## Suspicious cloud activity
keywords: cloud, aws, azure, gcp, iam, api key, access key, console login, role assumed
- Which identity or key performed the activity?
- Is the activity normal for that identity?
- What was created, changed or deleted?
- Are the identity's keys or sessions still valid?

## Vulnerability exploitation
keywords: exploit, cve-, vulnerability, rce, remote code, web shell, injection
- Which system and which vulnerability?
- Is the system actually vulnerable (version, patch level)?
- Did the attempt succeed (new process, file or account)?
- Is the system reachable from the internet?
"""

_SLUG = re.compile(r"[^a-z0-9]+")


def parse(text: str) -> List[dict]:
    """[{key, name, keywords, questions}] from the plain-text form. Raises ValueError with a readable reason."""
    if len(text or "") > MAX_CHARS:
        raise ValueError(f"at most {MAX_CHARS} characters")
    out: List[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("##"):
            name = line.lstrip("#").strip()[:60]
            if not name:
                raise ValueError("a checklist needs a name after ##")
            out.append({"key": _SLUG.sub("-", name.lower()).strip("-"), "name": name, "keywords": [], "questions": []})
        elif not out:
            raise ValueError("start each checklist with a line like: ## Phishing")
        elif line.lower().startswith("keywords:"):
            out[-1]["keywords"] = [k.strip().lower() for k in line.split(":", 1)[1].split(",") if k.strip()][:20]
        elif line.startswith("-"):
            out[-1]["questions"].append(line.lstrip("- ").strip()[:200])
        else:
            raise ValueError(f"not a checklist line: {line[:40]!r} (use ## Name, keywords: a, b, or - question)")
    if not out or len(out) > MAX_TYPES:
        raise ValueError(f"1 to {MAX_TYPES} checklists")
    for c in out:
        if not 1 <= len([q for q in c["questions"] if q]) <= MAX_QUESTIONS:
            raise ValueError(f"{c['name']}: 1 to {MAX_QUESTIONS} questions")
    if len({c["key"] for c in out}) != len(out):
        raise ValueError("two checklists have the same name")
    return out


BUILTIN = parse(BUILTIN_TEXT)


async def for_tenant(db: AsyncSession, tenant_id: int) -> List[dict]:
    """The organization's checklists: its own once an admin edited them, else the built-in ones."""
    from app.models.tenant import Tenant
    text = (await db.execute(select(Tenant.checklists).where(Tenant.id == tenant_id))).scalar()
    try:
        return parse(text) if text else BUILTIN
    except ValueError:  # saved text is validated on write; a bad one never blocks triage
        return BUILTIN


def match(lists: List[dict], title: str, description: str, tags: List[str]) -> Optional[dict]:
    """The checklist whose keywords (and name) the case mentions most, or None when none is mentioned."""
    hay = " ".join([title or "", description or "", *[str(t) for t in tags or []]]).lower()
    best, top = None, 0
    for c in lists:
        score = sum(1 for k in [c["name"].lower(), *c["keywords"]] if k and k in hay)
        if score > top:
            best, top = c, score
    return best


def _norm(text: str) -> str:
    return " ".join(str(text or "").lower().split())


def settle(checklist: dict, answers: List[dict], sources: List[dict]) -> Dict[str, Any]:
    """The checklist result stored on the triage run. An answer counts only when the evidence the model quoted is
    really in the case (`sources`: [{kind: description|event|artifact, id?, text}]); otherwise the question is
    unknown. The model's word that evidence exists is never taken."""
    by_n = {int(a["n"]): a for a in answers if isinstance(a, dict) and str(a.get("n", "")).isdigit()}
    items = []
    for i, question in enumerate(checklist["questions"], 1):
        a = by_n.get(i) or {}
        answer, quote = str(a.get("answer") or "").strip()[:400], str(a.get("evidence") or "").strip()[:300]
        # A quote shortened with "..." is checked piece by piece: every piece must be in the same source.
        pieces = [p for p in (_norm(x) for x in re.split(r"\.{3,}|…", quote)) if len(p) >= 8]
        src = next((s for s in sources if pieces and all(p in _norm(s["text"]) for p in pieces)), None)
        known = bool(answer) and not answer.lower().startswith(("unknown", "n/a", "none")) and src is not None
        items.append({"question": question, "answer": answer if known else None, "evidence": quote if known else None,
                      "source": src["kind"] if known else None, "source_id": src.get("id") if known else None})
    answered = sum(1 for it in items if it["answer"])
    # ponytail: three steps from the share of answered questions; not a calibrated probability.
    confidence = "high" if answered == len(items) else "medium" if answered * 2 >= len(items) else "low"
    return {"type": checklist["key"], "name": checklist["name"], "items": items, "answered": answered,
            "total": len(items), "confidence": confidence}


def digest(result: Dict[str, Any]) -> str:
    """The settled checklist as prompt text for the verdict step."""
    lines = [f"Checklist for {result['name']} ({result['answered']} of {result['total']} answered from the case):"]
    for it in result["items"]:
        lines.append(f"  - {it['question']} " + (f"-> {it['answer']}" if it["answer"] else "-> unknown"))
    return "\n".join(lines)
