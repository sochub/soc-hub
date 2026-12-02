"""Looks up the reference pack (app.knowledge.pack) for what a case and a question mention, and checks the
references a reply cites. Retrieval is keyword matching: no model, no network.
# ponytail: term counting, not embeddings. Move to the full-text search precedents use if entries are missed.
"""
import re
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.knowledge.pack import build

PACK = build()
VERSION: str = PACK["version"]
BY_ID: Dict[str, dict] = {e["id"]: e for e in PACK["entries"]}
# How many entries of each kind go into one prompt. Tactics are never retrieved on their own (their names are
# ordinary words); they are there so a cited tactic can be checked.
LIMITS = {"technique": 3, "benign_cause": 1, "ir_phase": 1}
KIND_LABEL = {"technique": "ATT&CK technique", "tactic": "ATT&CK tactic", "ir_phase": "incident response phase",
              "benign_cause": "common benign cause", "kev": "CISA Known Exploited Vulnerabilities"}
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_REF = re.compile(r"\[ref:\s*([A-Za-z0-9.\-]{2,40})\s*\]")
_BARE = re.compile(r"\[(T\d{4}(?:\.\d{3})?)\](?!\()")
UNKNOWN_REF = "[unsourced]"

GUIDE = (
    "- **Reference**: when a Reference section is given, use it instead of your memory for technique IDs, what a "
    "response phase needs to be done, and common benign causes. Cite an entry you use by its id, exactly as "
    "written: \"This is phishing [ref: T1566].\" Never write a technique ID that is not in the Reference section; "
    "when the reference has no entry that fits, say the technique is not in the reference\n"
)


def retrieve(text: str) -> List[dict]:
    """The pack entries a text mentions most, at most LIMITS per kind; [] when it mentions none."""
    hay = " ".join(str(text or "").lower().split())
    scored = []
    for e in PACK["entries"]:
        if e["kind"] not in LIMITS:
            continue
        score = sum(1 for t in e["terms"] if t and re.search(rf"(?<![a-z0-9]){re.escape(t)}", hay))
        if score:
            # A sub-technique that matches wins over its parent at the same score: it is the more exact answer.
            scored.append((-score, -e["id"].count("."), e["id"], e))
    out, used = [], {k: 0 for k in LIMITS}
    for _, _, _, e in sorted(scored, key=lambda s: s[:3]):
        if used[e["kind"]] < LIMITS[e["kind"]]:
            used[e["kind"]] += 1
            out.append(e)
    return out


def cves(text: str) -> List[str]:
    return sorted({m.upper() for m in _CVE.findall(text or "")})[:10]


async def kev_entries(db: AsyncSession, text: str) -> List[dict]:
    """The CVEs a text names that are in the CISA Known Exploited Vulnerabilities data the security briefs hold.
    Only recent additions are ingested, so a CVE missing here is NOT thereby unexploited: absence says nothing."""
    from app.models.brief import BriefItem, BriefSource
    ids = cves(text)
    if not ids:
        return []
    rows = (await db.execute(
        select(BriefItem.guid, BriefItem.title, BriefItem.summary).join(BriefSource, BriefSource.id == BriefItem.source_id)
        .where(BriefSource.format == "cisa_kev", BriefSource.tenant_id.is_(None), BriefItem.guid.in_(ids)))).all()
    return [{"id": f"KEV-{guid}", "kind": "kev", "name": title, "terms": [],
             "text": f"Listed as exploited in the wild. {summary}"[:600]} for guid, title, summary in rows]


def format_reference(entries: List[dict]) -> str:
    """The Reference section of a prompt; "" for no entries. Product text, so it sits outside the data fence
    (the KEV entries are feed text and are cut short, but come from the built-in CISA source only)."""
    if not entries:
        return ""
    lines = [f"\n--- REFERENCE (shipped with the product, pack {VERSION}) ---"]
    for e in entries:
        where = f", {e['tactic']}" if e.get("tactic") else ""
        lines.append(f"[ref: {e['id']}] {e['name']} ({KIND_LABEL[e['kind']]}{where}): {e['text']}")
    lines.append("--- END REFERENCE ---")
    return "\n".join(lines)


def _link(e: dict) -> str:
    if e["kind"] == "technique":
        return f"[{e['id']} {e['name']}](https://attack.mitre.org/techniques/{e['id'].replace('.', '/')}/)"
    if e["kind"] == "tactic":
        return f"[{e['id']} {e['name']}](https://attack.mitre.org/tactics/{e['id']}/)"
    if e["kind"] == "kev":
        return f"[{e['id'][4:]} (CISA KEV)](https://nvd.nist.gov/vuln/detail/{e['id'][4:]})"
    return f"(reference: {e['name']})"


def link_refs(text: str, context: Optional[Dict[str, Any]] = None) -> str:
    """A reply with each "[ref: ID]" checked: an entry of the pack (or one of the turn's KEV entries) becomes its
    name and, for ATT&CK and KEV, a link; an id that is in neither becomes "[unsourced]". A bare "[T1566]" is
    read the same way, unless the case has a task with that label (run this before sources.link_sources)."""
    context = context or {}
    known = {**BY_ID, **{e["id"]: e for e in context.get("kev") or []}}
    tasks = {f"T{t['id']}" for t in context.get("tasks") or []}
    text = _BARE.sub(lambda m: _link(BY_ID[m.group(1)]) if m.group(1) in BY_ID and m.group(1) not in tasks else m.group(0),
                     text or "")
    return _REF.sub(lambda m: _link(known[m.group(1)]) if m.group(1) in known else UNKNOWN_REF, text)


def for_context(context: Dict[str, Any], message: str = "") -> List[dict]:
    """The entries for one prompt: what the case and the analyst's message mention, plus the turn's KEV entries."""
    case_text = " ".join([str(context.get("title") or ""), str(context.get("description") or ""),
                          " ".join(str(t) for t in context.get("tags") or [])])
    return retrieve(f"{message} {message} {case_text}") + list(context.get("kev") or [])
