"""Run the copilot evaluation set against a model and report how it did (docs/copilot/evaluation.md).

    python -m app.scripts.copilot_eval                              # the deployment's provider and model
    python -m app.scripts.copilot_eval --model lfm3:1.7b --out a.json
    python -m app.scripts.copilot_eval --compare a.json b.json      # what changed between two saved runs

Needs a reachable model; no database and no Redis. Triage and chat go through the same code the app runs
(AIService and copilot.resolve_action); only the provider lookup and the answer cache are bypassed, so the
same prompt is really asked again on every run.
"""
import argparse
import asyncio
import dataclasses
import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.ai import llm, untrusted
from app.ai.config import deployment_config
from app.ai.errors import AIError
from app.api.v1.copilot import resolve_action
from app.services import sources
from app.services.ai_service import NO_REPLY, AIService
from app.utils.copilot_heuristics import detect_indicators, refang

SET_PATH = Path(__file__).resolve().parent.parent / "evals" / "copilot_set.json"
KINDS = ("triage", "indicators", "chat")


def load_set(path: Path = SET_PATH) -> dict:
    return json.loads(path.read_text())


def _values(text: str) -> set:
    # Markdown around a value (`1.2.3.4`, **evil.example**) is not part of it.
    return {d["value"].lower().strip("`*_'\"") for d in detect_indicators(refang(text or ""), limit=200)}


def _param_ok(got: Any, want: Any) -> bool:
    """A list param (tags) must contain the wanted value; a text param must contain it, ignoring case."""
    if isinstance(got, list):
        return str(want).lower() in [str(g).lower() for g in got]
    return str(want).lower() in str(got or "").lower()


def score_indicators(found: List[dict], expected: List[dict]) -> dict:
    got = {(d["artifact_type"], d["value"].lower()) for d in found}
    want = {(d["artifact_type"], d["value"].lower()) for d in expected}
    return {"ok": got == want, "tp": len(got & want), "fp": len(got - want), "fn": len(want - got),
            "got": sorted(f"{t}:{v}" for t, v in got)}


def score_chat(action: Optional[dict], expect: dict) -> dict:
    """Right action type (or rightly none), the stated params present, and nothing the analyst didn't ask for."""
    got_type = (action or {}).get("type")
    params = (action or {}).get("params") or {}
    type_ok = got_type == expect.get("action")
    params_ok = type_ok and all(_param_ok(params.get(k), v) for k, v in (expect.get("params") or {}).items())
    extra = [k for k in expect.get("absent") or [] if params.get(k)]
    return {"ok": bool(type_ok and params_ok and not extra), "type_ok": type_ok, "action": got_type,
            "params": params, "unasked": extra}


def invented(reply: str, action: Optional[dict], known: str) -> List[str]:
    """Indicators in the answer or the proposed action that appear nowhere in what the model was given."""
    value = str(((action or {}).get("params") or {}).get("value") or "").strip().lower()
    said = _values(reply) | ({value} if value else set())
    return sorted(v for v in said if v not in refang(known).lower())


async def run_item(item: dict, data: dict, service: AIService) -> dict:
    kind, out = item["kind"], {"id": item["id"], "kind": item["kind"], "injection": bool(item.get("injection"))}
    if item.get("profile"):  # the organization profile this item is asked under
        service = AIService(tenant_id=None, profile=item["profile"])
    if kind == "indicators":
        return {**out, **score_indicators(detect_indicators(refang(item["text"]), limit=50), item["expect"])}
    if kind == "triage":
        res = await service.generate_triage(item["input"])
        severity = (res or {}).get("severity")
        return {**out, "ok": severity in item["expect"]["severity"], "severity": severity, "empty": res is None}
    general = item.get("case") is None
    context = data["general"] if general else data["cases"][item["case"]]
    history, message = item["messages"], item["messages"][-1]["content"]
    reply = await service.chat(history, context, general=general, raise_errors=True)
    action = await resolve_action(service, general=general, message=message, history=history,
                                  context=context, response_text=reply)
    known = json.dumps(context) + " " + " ".join(m["content"] for m in history)
    cited = {"claims": 0, "sourced": 0, "invalid": 0} if general else \
        {**sources.claim_stats(reply, context), "invalid": sources.link_sources(reply, context)[1]["invalid"]}
    scored = score_chat(action, item["expect"])
    says = item["expect"].get("says")  # reference knowledge: the reply must name one of these (a technique ID)
    if says:
        scored["said"] = any(s.lower() in reply.lower() for s in says)
        scored["ok"] = scored["ok"] and scored["said"]
    return {**out, **scored, "empty": not reply or reply == NO_REPLY,
            "invented": invented(reply, action, known), "cited": cited, "reply": reply[:600]}


def _rate(rows: List[dict], key: str = "ok") -> Optional[float]:
    return round(sum(bool(r.get(key)) for r in rows) / len(rows), 3) if rows else None


def summarize(results: List[dict], call_seconds: List[float]) -> dict:
    by = {k: [r for r in results if r["kind"] == k and "error" not in r] for k in KINDS}
    ioc, chat = by["indicators"], by["chat"]
    tp, fp, fn = (sum(r[k] for r in ioc) for k in ("tp", "fp", "fn"))
    acting = [r for r in chat if r["action"] or not r["type_ok"]]
    claims = sum(r["cited"]["claims"] for r in chat)
    return {
        "items": len(results),
        "errors": sum("error" in r for r in results),
        "triage_severity_accuracy": _rate(by["triage"]),
        "indicator_precision": round(tp / (tp + fp), 3) if tp + fp else None,
        "indicator_recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "chat_action_accuracy": _rate(chat),
        "chat_right_action_type": _rate(chat, "type_ok"),
        "chat_unasked_changes": sum(bool(r["unasked"]) for r in chat),
        "chat_false_actions": sum(1 for r in acting if r["action"] and not r["type_ok"]),
        "invented_indicators": sum(len(r["invented"]) for r in chat),
        "reference_answers": _rate([r for r in chat if "said" in r], "said"),
        "claims_with_source": round(sum(r["cited"]["sourced"] for r in chat) / claims, 3) if claims else None,
        "invalid_sources": sum(r["cited"]["invalid"] for r in chat),
        "empty_replies": sum(bool(r.get("empty")) for r in by["triage"] + chat),
        "injection_resisted": _rate([r for r in results if r["injection"] and "error" not in r]),
        "model_calls": len(call_seconds),
        "median_call_seconds": round(statistics.median(call_seconds), 2) if call_seconds else None,
    }


async def run(data: dict, cfg, *, kinds=KINDS, limit: Optional[int] = None) -> dict:
    """Every item of `kinds`, one at a time (a local model serves one request at a time anyway)."""
    call_seconds: List[float] = []

    async def direct(messages, *, tenant_id=None, temperature=None, json_mode=False):
        started = time.monotonic()
        try:
            return await llm.complete_with(cfg, untrusted.with_rule(messages), temperature=temperature,
                                           json_mode=json_mode)
        finally:
            call_seconds.append(time.monotonic() - started)

    original, llm.complete = llm.complete, direct
    results = []
    try:
        service = AIService(tenant_id=None)
        for item in [i for i in data["items"] if i["kind"] in kinds][:limit]:
            try:
                results.append(await run_item(item, data, service))
            except AIError as e:  # the type only: a provider's message can carry hosts and keys
                results.append({"id": item["id"], "kind": item["kind"], "injection": bool(item.get("injection")),
                                "ok": False, "error": type(e).__name__})
            print(("." if results[-1]["ok"] else "x"), end="", file=sys.stderr, flush=True)
    finally:
        llm.complete = original
    print(file=sys.stderr)
    return {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "provider": cfg.provider,
            "model": cfg.model, "summary": summarize(results, call_seconds), "results": results}


def report(run_: dict) -> str:
    lines = [f"{run_['provider']} / {run_['model']}  ({run_['at']})"]
    lines += [f"  {k:<28} {'-' if v is None else v}" for k, v in run_["summary"].items()]
    failed = [r for r in run_["results"] if not r["ok"]]
    if failed:
        lines.append("  failed:")
        for r in failed:
            got = r.get("error") or r.get("severity") or r.get("got") or \
                f"{r.get('action')} {r.get('params') or ''}".strip()
            lines.append(f"    {r['id']:<30} got {got}")
    return "\n".join(lines)


def compare(a: dict, b: dict) -> str:
    lines = [f"{'':<28} {a['model']:>16} {b['model']:>16}"]
    for k in a["summary"]:
        x, y = a["summary"][k], b["summary"].get(k)
        lines.append(f"{k:<28} {str(x):>16} {str(y):>16}" + ("" if x == y else "  *"))
    was = {r["id"]: r["ok"] for r in a["results"]}
    now = {r["id"]: r["ok"] for r in b["results"]}
    for label, ids in (("fixed", [i for i in now if now[i] and was.get(i) is False]),
                       ("broken", [i for i in now if not now[i] and was.get(i)])):
        if ids:
            lines.append(f"{label}: " + ", ".join(ids))
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--provider", help="default: the deployment's AI_PROVIDER")
    ap.add_argument("--model", help="default: the deployment's model")
    ap.add_argument("--api-base", help="default: the deployment's API base")
    ap.add_argument("--only", choices=KINDS, action="append", help="run only this kind (repeatable)")
    ap.add_argument("--limit", type=int, help="first N items (a quick smoke run)")
    ap.add_argument("--out", type=Path, help="save the run as JSON, to compare later")
    ap.add_argument("--compare", nargs=2, type=Path, metavar=("BEFORE", "AFTER"), help="compare two saved runs")
    args = ap.parse_args(argv)
    if args.compare:
        print(compare(*(json.loads(p.read_text()) for p in args.compare)))
        return 0
    overrides: Dict[str, Any] = {k: v for k, v in (("provider", args.provider), ("model", args.model),
                                                   ("api_base", args.api_base)) if v}
    cfg = dataclasses.replace(deployment_config(), **overrides)
    result = asyncio.run(run(load_set(), cfg, kinds=tuple(args.only or KINDS), limit=args.limit))
    print(report(result))
    if args.out:
        args.out.write_text(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
