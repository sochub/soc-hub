"""Wazuh 5 findings pull through the real workflow engine, against pages shaped like the documents a Wazuh 5.0
indexer returns from wazuh-findings-v5-*. Also: a root pasted without its line breaks is still read."""
import asyncio
import secrets
import ssl
from types import SimpleNamespace
from urllib.parse import parse_qsl, urlsplit

import certifi
from sqlalchemy import delete, select

import app.tasks.workflows as tw
from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.models.audit_log import AuditLog
from app.models.case import Alert
from app.models.tenant import Tenant
from app.models.tenant_secret import TenantSecret
from app.models.user import User
from app.models.workflow import Workflow, WorkflowRun
from app.utils.crypto import encrypt
from app.workflows import runtime
from app.workflows import templates as tpl
from app.workflows.nodes import http as wfhttp
from app.workflows.validation import validate_graph

HOST = "wazuh-indexer.example.com"
PARAMS = {"WAZUH_INDEXER_HOST": HOST, "WAZUH_INDEXER_PORT": "9200", "WAZUH_INDEXER_USER": "soc-hub-read",
          "WAZUH_MIN_LEVEL": "medium", "WAZUH_DASHBOARD_HOST": "wazuh.example.com"}
ROOT = "-----BEGIN CERTIFICATE-----\nMIIBfTCCASOg\n-----END CERTIFICATE-----"
INDEX = ".ds-wazuh-findings-v5-system-activity-000001"


def _finding(i, level="high", title=None, agent="WIN-K4T9HD1CHGM"):
    src = {"@timestamp": f"2026-12-19T08:{i // 60:02d}:{i % 60:02d}.000Z", "event": {"code": "4719", "original": "<Event/>"},
           "wazuh": {"rule": {"id": "21bbb14c-3b6f-5e29-909d-0d7b82edf11a", "level": level,
                              "title": title or f"Audit or logging policy changed - {i}"},
                     "integration": {"name": "windows", "category": "system-activity"}}}
    if agent:
        src["wazuh"]["agent"] = {"id": "001", "name": agent}
    return {"_index": INDEX, "_id": f"f{i}", "_source": src}


class Indexer:
    def __init__(self, findings, fail_from=None):
        self.findings, self.calls, self.fail_from = findings, [], fail_from  # fail_from: offset whose page answers 503

    async def send(self, url, method, headers, body, pinned_ip, secret=False, timeout=15, verify=True):
        parts = urlsplit(url)
        q = dict(parse_qsl(parts.query))
        self.calls.append((parts.path, q, body, headers, verify))
        start, size = int(q.get("from", 0)), int(q.get("size", 10))
        if self.fail_from is not None and start >= self.fail_from:
            return {"status": 503, "headers": {}, "body": {"error": "unavailable"}}
        page = self.findings[start:start + size]
        return {"status": 200, "headers": {}, "body": {"hits": {"total": {"value": len(self.findings), "relation": "eq"}, "hits": page}}}


def _queue(monkeypatch):
    q = []
    monkeypatch.setattr(tw.advance_run_task, "delay", lambda rid: q.append(("advance", rid)))
    monkeypatch.setattr(tw.execute_step_task, "delay", lambda sid: q.append(("exec", sid)))
    monkeypatch.setattr(tw.loop_tick_task, "delay", lambda sid: q.append(("tick", sid)))
    monkeypatch.setattr(tw.execute_step_task, "apply_async", lambda args, countdown=0: q.append(("exec", args[0])))
    return q


async def _drain(q):
    fns = {"advance": runtime.advance_run, "exec": runtime.execute_step, "tick": runtime.loop_tick}
    n = 0
    while q:
        kind, ident = q.pop(0)
        await fns[kind](ident)
        n += 1
        assert n < 5000, "run did not settle"


def _installed(**params):
    tpl.reset_cache()
    return tpl.apply_params(tpl.get_template("wazuh5-findings-pull"), {**PARAMS, **params})


def test_template_is_valid_and_read_only():
    out = _installed()
    assert validate_graph(out["graph"], out["trigger_type"]) == []
    http = [n for n in out["graph"]["nodes"] if n["type"] == "http_request"]
    assert len(http) == 1 and http[0]["config"]["url"] == f"https://{HOST}:9200/wazuh-findings-v5-*/_search?size=100"
    assert http[0]["config"]["method"] == "POST" and all(s["hosts"] == [HOST] for s in out["secrets"])


async def _run(monkeypatch, findings, graph_edit=None, fail_from=None, **params):
    q, idx = _queue(monkeypatch), Indexer(findings, fail_from)
    monkeypatch.setattr(wfhttp, "_send", idx.send)
    monkeypatch.setattr(wfhttp, "assert_url_allowed", lambda url, allowlist: None)
    monkeypatch.setattr(wfhttp, "trust_ca", lambda pem: "CTX")
    h = secrets.token_hex(3)
    async with AsyncSessionLocal() as db:
        t = Tenant(name="wf-wazuh5", slug=f"wf-wazuh5-{h}")
        u = User(email=f"wf-wazuh5-{h}@example.test", hashed_password=get_password_hash(secrets.token_hex(8)), is_active=True)
        db.add_all([t, u])
        await db.flush()
        tid, uid = t.id, u.id
        try:
            db.add(TenantSecret(tenant_id=tid, name="WAZUH_INDEXER_PASSWORD", value_enc=encrypt("pw-wazuh"), allowed_hosts=[HOST]))
            db.add(TenantSecret(tenant_id=tid, name="WAZUH_ROOT_CA", value_enc=encrypt(ROOT), allowed_hosts=[HOST]))
            out = _installed(**params)
            if graph_edit:
                graph_edit(out["graph"])
            wf = Workflow(tenant_id=tid, name=out["name"], enabled=True, trigger_type=out["trigger_type"],
                          trigger_filter=out["trigger_filter"], graph=out["graph"], version=1, created_by=uid)
            db.add(wf)
            await db.commit()
            run = await runtime.create_run(db, wf, trigger_payload={
                "event": "schedule", "fired_at": "2026-12-19T08:30:00Z", "since": "2026-12-19T08:00:00Z", "case_id": None, "alert_id": None, "changes": {}})
            await db.commit()
            tw.advance_run_task.delay(run.id)
            await _drain(q)
            status = (await db.get(WorkflowRun, run.id, populate_existing=True)).status
            alerts = {a.external_id: SimpleNamespace(source=a.source, severity=a.severity, title=a.title, payload=a.payload)
                      for a in (await db.execute(select(Alert).where(Alert.tenant_id == tid))).scalars()}
            return status, alerts, idx.calls
        finally:
            await db.rollback()
            await db.execute(delete(Workflow).where(Workflow.tenant_id == tid))  # runs and steps cascade
            await db.execute(delete(Alert).where(Alert.tenant_id == tid))
            await db.execute(delete(TenantSecret).where(TenantSecret.tenant_id == tid))
            await db.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
            await db.execute(delete(User).where(User.id == uid))
            await db.execute(delete(Tenant).where(Tenant.id == tid))
            await db.commit()


def test_findings_become_alerts_across_pages(monkeypatch):
    findings = [_finding(i) for i in range(150)]
    findings[0] = _finding(0, "critical", "Windows system process name started outside System32 (Security) - C:\\Users\\Public\\svchost.exe")
    findings[1] = _finding(1, "medium", "Registry modified", agent=None)
    findings[1]["_source"]["host"] = {"name": "ws-12"}
    findings[2] = _finding(2, "informational", "Service stopped")
    findings[3] = _finding(3, "low", "Logon", agent=None)
    findings[3]["_source"]["host"] = {"hostname": "srv-db-01"}   # the field the Wazuh 5 documentation shows

    async def go():
        try:
            return await _run(monkeypatch, findings)
        finally:
            await engine.dispose()
    status, alerts, calls = asyncio.run(go())
    assert status == "succeeded" and len(alerts) == 150
    assert [c[1].get("from") for c in calls] == [None, "100"]  # two pages of 100
    path, _, body, headers, verify = calls[0]
    assert path == "/wazuh-findings-v5-*/_search" and headers["Authorization"].startswith("Basic ") and verify == "CTX"
    assert body["query"]["bool"]["filter"] == [{"range": {"@timestamp": {"gte": "2026-12-19T08:00:00Z"}}},
                                               {"terms": {"wazuh.rule.level": ["medium", "high", "critical"]}}]
    assert "event.original" in body["_source"]["excludes"]
    assert (alerts["f0"].severity, alerts["f0"].title) == (
        "critical", "Windows system process name started outside System32 (Security) - C:\\Users\\Public\\svchost.exe (WIN-K4T9HD1CHGM)")
    assert (alerts["f1"].severity, alerts["f1"].title) == ("medium", "Registry modified (ws-12)")
    assert alerts["f2"].severity == "info" and alerts["f99"].severity == "high"
    assert (alerts["f3"].severity, alerts["f3"].title) == ("low", "Logon (srv-db-01)")
    a = alerts["f0"]
    assert a.source == "wazuh" and a.payload["wazuh"]["rule"]["level"] == "critical"
    assert a.payload["wazuh_url"] == f"https://wazuh.example.com/app/discover#/doc/wazuh-findings-v5*/{INDEX}?id=f0"
    assert not any(k.startswith("findings-pull-incomplete") for k in alerts)


def test_more_than_a_run_can_take_raises_an_alert(monkeypatch):
    def small_pages(graph):  # 2 per page, 1 page: the same wiring as 100 x 5, without 500 child runs
        pull = next(n for n in graph["nodes"] if n["id"] == "pull")
        pull["config"]["url"] = pull["config"]["url"].replace("size=100", "size=2")
        pull["config"]["paginate"]["max_pages"] = 1

    async def go():
        try:
            return await _run(monkeypatch, [_finding(i) for i in range(7)], small_pages, WAZUH_MIN_LEVEL="high")
        finally:
            await engine.dispose()
    status, alerts, calls = asyncio.run(go())
    assert status == "succeeded" and len(calls) == 1
    assert calls[0][2]["query"]["bool"]["filter"][1] == {"terms": {"wazuh.rule.level": ["high", "critical"]}}
    over = alerts.pop("findings-pull-incomplete:2026-12-19T08:00:00Z")
    assert over.severity == "high" and over.title == "Wazuh findings pull incomplete: 7 matched since 2026-12-19T08:00:00Z, 2 pulled"
    assert set(alerts) == {"f0", "f1"}


def test_a_failed_later_page_fails_the_run_and_creates_nothing(monkeypatch):
    async def go():
        try:
            return await _run(monkeypatch, [_finding(i) for i in range(150)], fail_from=100)
        finally:
            await engine.dispose()
    status, alerts, calls = asyncio.run(go())
    assert status == "failed" and alerts == {} and len(calls) >= 2   # not the "pull incomplete" alert: nothing at all


def test_an_unknown_level_falls_back_to_medium():
    out = _installed(WAZUH_MIN_LEVEL="severe")
    pull = next(n for n in out["graph"]["nodes"] if n["id"] == "pull")
    expr = pull["config"]["body"]["query"]["bool"]["filter"][1]["terms"]["wazuh.rule.level"]
    from app.workflows.templating import render
    assert render(expr, {}) == ["medium", "high", "critical"]


def test_a_root_pasted_on_one_line_is_still_read():
    root = open(certifi.where()).read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    for flat in (root.replace("\n", ""), root.replace("\n", " "), root.replace("\n", "\r\n")):
        ctx = wfhttp.trust_ca(flat)
        assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert wfhttp._pem_lines("not a pem") == "not a pem"
    two = wfhttp._pem_lines(root.replace("\n", "") + " " + root.replace("\n", " "))  # a chain pasted on one line
    one = wfhttp._pem_lines(root)                          # the block alone: certifi puts comment lines before it
    assert one.startswith("-----BEGIN CERTIFICATE-----\n") and two == one + one
    for broken in ("-----BEGIN CERTIFICATE-----MIIB", "-----BEGIN certificate-----x-----END certificate-----",
                   "-----BEGIN CERTIFICATE-----x-----END OTHER-----"):
        assert wfhttp._pem_lines(broken) == broken
    import time
    hostile = "-----BEGIN  -----" + "-----BEGIN  -----a" * 20000   # the shape that made a regular expression slow
    t0 = time.monotonic()
    assert wfhttp._pem_lines(hostile) == hostile
    assert time.monotonic() - t0 < 1
