"""Wazuh templates (alerts pull, device evidence) through the real workflow engine, against answers shaped like the
documents a Wazuh 4.14 indexer returns. Also: the HTTP step's private root certificate (ca_cert)."""
import asyncio
import secrets
import ssl
from urllib.parse import urlsplit

from sqlalchemy import delete, select

import app.tasks.workflows as tw
from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.device_evidence import service
from app.models.audit_log import AuditLog
from app.models.case import Alert, Case
from app.models.case_asset import CaseAsset
from app.models.device_evidence import DeviceEvidence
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
PARAMS = {"WAZUH_INDEXER_HOST": HOST, "WAZUH_INDEXER_PORT": "9200", "WAZUH_INDEXER_USER": "soc-hub-read", "WAZUH_MIN_LEVEL": "10"}
# A throwaway self-signed root, only so ca_cert has something real to parse.
ROOT = """-----BEGIN CERTIFICATE-----
MIIBfTCCASOgAwIBAgIUQmJ0V2F6dWhUZXN0Um9vdENBMDEwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJdGVzdC1yb290MB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAw
MDAwMFowFDESMBAGA1UEAwwJdGVzdC1yb290MFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAE
-----END CERTIFICATE-----"""


def _agent(name, aid="001"):
    return {"agent": {"id": aid, "name": name, "host": {"ip": "172.21.0.6"}, "version": "v4.14.11"},
            "host": {"hostname": name, "os": {"name": "Amazon Linux", "platform": "amzn", "version": "2023"}}}


def _hits(rows, total=None):
    return {"hits": {"total": {"value": len(rows) if total is None else total}, "hits": [{"_id": f"id{i}", "_source": r} for i, r in enumerate(rows)]}}


class Indexer:
    def __init__(self):
        self.calls = []
        self.agents = [_agent("ws-12"), _agent("ws-120", "002")]
        self.alerts = [
            {"timestamp": "2026-12-08T14:27:31.279+0000", "rule": {"level": 15, "description": "Multiple authentication failures"}, "agent": {"name": "ws-12"}},
            {"timestamp": "2026-12-08T14:28:00.000+0000", "rule": {"level": 10, "description": "sshd: brute force"}, "agent": {"name": "wazuh.manager"},
             "predecoder": {"hostname": "ws-12"}},
            {"timestamp": "2026-12-08T14:29:00.000+0000", "rule": {"level": 12}}]

    async def send(self, url, method, headers, body, pinned_ip, secret=False, timeout=15, verify=True):
        parts = urlsplit(url)
        index = parts.path.split("/")[1]
        self.calls.append((index, body, headers, verify, parts.port))
        if index == "wazuh-alerts-*":
            return {"status": 200, "headers": {}, "body": _hits(self.alerts)}
        if index == "wazuh-states-inventory-system-*":
            return {"status": 200, "headers": {}, "body": _hits(self.agents)}
        if index == "wazuh-states-vulnerabilities-*":
            return {"status": 200, "headers": {}, "body": _hits([{"vulnerability": {"id": "CVE-2026-88823", "severity": "High", "score": {"base": 8.1}},
                                                                   "package": {"name": "openssl-libs", "version": "3.5.8"}}], total=120)}
        if index == "wazuh-states-inventory-ports-*":
            return {"status": 403, "headers": {}, "body": {"error": "no permissions"}}
        if index == "wazuh-states-inventory-processes-*":
            return {"status": 200, "headers": {}, "body": _hits([{"process": {"pid": 35, "name": "sshd", "parent": {"pid": 1}}}])}
        return {"status": 200, "headers": {}, "body": _hits([{"user": {"name": "ana.diaz", "shell": "/bin/bash"}, "login": {"status": True}}])}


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
        assert n < 500, "run did not settle"


def test_templates_are_valid_and_read_only():
    tpl.reset_cache()
    by_key = {t["key"]: t for t in tpl.load_templates()}
    for key in ("wazuh-alerts-pull", "device-evidence-wazuh"):
        out = tpl.apply_params(by_key[key], PARAMS)
        assert validate_graph(out["graph"], out["trigger_type"]) == [], key
        http = [n for n in out["graph"]["nodes"] if n["type"] == "http_request"]
        assert http and all(n["config"]["url"].startswith(f"https://{HOST}:9200/") and n["config"]["url"].endswith("/_search") for n in http)
        assert all(s["hosts"] == [HOST] for s in out["secrets"])


async def _scenario(monkeypatch):
    q, idx = _queue(monkeypatch), Indexer()
    trusted = []
    monkeypatch.setattr(wfhttp, "_send", idx.send)
    monkeypatch.setattr(wfhttp, "assert_url_allowed", lambda url, allowlist: None)
    monkeypatch.setattr(wfhttp, "trust_ca", lambda pem: trusted.append(pem) or "CTX")
    tpl.reset_cache()
    h = secrets.token_hex(3)
    async with AsyncSessionLocal() as db:
        t = Tenant(name="wf-wazuh", slug=f"wf-wazuh-{h}", device_sources={"never_query": ["dc-*"]})
        u = User(email=f"wf-wazuh-{h}@example.test", hashed_password=get_password_hash(secrets.token_hex(8)), is_active=True)
        db.add_all([t, u])
        await db.flush()
        tid, uid = t.id, u.id
        case = Case(title="Brute force on ws-12", tenant_id=tid, tags=[])
        db.add(case)
        await db.flush()
        cid = case.id
        try:
            db.add(TenantSecret(tenant_id=tid, name="WAZUH_INDEXER_PASSWORD", value_enc=encrypt("pw-wazuh"), allowed_hosts=[HOST]))
            db.add(TenantSecret(tenant_id=tid, name="WAZUH_ROOT_CA", value_enc=encrypt(ROOT), allowed_hosts=[HOST]))
            by_key = {x["key"]: x for x in tpl.load_templates()}
            wfs = {}
            for key in ("wazuh-alerts-pull", "device-evidence-wazuh"):
                out = tpl.apply_params(by_key[key], PARAMS)
                wfs[key] = Workflow(tenant_id=tid, name=out["name"], enabled=True, trigger_type=out["trigger_type"],
                                    trigger_filter=out["trigger_filter"], graph=out["graph"], version=1, created_by=uid)
                db.add(wfs[key])
            assets = {n: CaseAsset(case_id=cid, tenant_id=tid, name=n, asset_type="host") for n in ("WS-12.corp.example", "dc-01", "ws-99")}
            db.add_all(assets.values())
            await db.commit()
            aid = {n: a.id for n, a in assets.items()}

            # ── alerts pull ──
            run = await runtime.create_run(db, wfs["wazuh-alerts-pull"], trigger_payload={
                "event": "schedule", "fired_at": "2026-12-08T14:30:00Z", "since": "2026-12-08T14:25:00Z", "case_id": None, "alert_id": None, "changes": {}})
            await db.commit()
            tw.advance_run_task.delay(run.id)
            await _drain(q)
            assert (await db.get(WorkflowRun, run.id, populate_existing=True)).status == "succeeded"
            alerts = {a.external_id: a for a in (await db.execute(select(Alert).where(Alert.tenant_id == tid))).scalars()}
            assert {k: (a.severity, a.title) for k, a in alerts.items()} == {
                "id0": ("critical", "Multiple authentication failures (ws-12)"), "id1": ("medium", "sshd: brute force (ws-12)"),
                "id2": ("high", "Wazuh alert (unknown host)")}
            assert alerts["id0"].source == "wazuh" and alerts["id0"].payload["rule"]["level"] == 15
            index, body, headers, verify, port = idx.calls[0]
            assert body["query"]["bool"]["filter"] == [{"range": {"timestamp": {"gte": "2026-12-08T14:25:00Z"}}}, {"range": {"rule.level": {"gte": "10"}}}]
            assert headers["Authorization"].startswith("Basic ") and verify == "CTX" and port == 9200 and trusted == [ROOT]

            async def pull(name):
                async with AsyncSessionLocal() as s:
                    runs = await service.start(s, case=await s.get(Case, cid), asset=await s.get(CaseAsset, aid[name]), user_id=uid)
                    await s.commit()
                    service.queue(runs)
                    ids = [r.id for r in runs]
                await _drain(q)
                async with AsyncSessionLocal() as s:
                    statuses = set((await s.execute(select(WorkflowRun.status).where(WorkflowRun.id.in_(ids)))).scalars())
                    rows = [r for r in await service.latest(s, tid, cid) if r.asset_id == aid[name]]
                return statuses, rows[0] if rows else None

            # ── device evidence: ws-12, not ws-120 (the lookup is by prefix, the match is exact) ──
            idx.calls.clear()
            statuses, ev = await pull("WS-12.corp.example")
            assert statuses == {"succeeded"} and ev.tool == "Wazuh" and ev.status == "ok"
            assert (ev.device["id"], ev.device["hostname"], ev.device["os"], ev.device["ip"]) == ("001", "ws-12", "linux", "172.21.0.6")
            assert idx.calls[0][1]["query"] == {"prefix": {"agent.name": {"value": "WS-12", "case_insensitive": True}}}
            assert all(c[1]["query"] == {"term": {"agent.id": "001"}} for c in idx.calls[1:]) and len(idx.calls) == 5
            by = {s["title"]: s for s in ev.sections}
            vuln = by["Open vulnerabilities"]
            assert vuln["rows"][0] == {"id": "CVE-2026-88823", "severity": "High", "base": 8.1, "name": "openssl-libs", "version": "3.5.8",
                                       "condition": None, "published_at": None, "detected_at": None} and vuln["truncated"]
            assert by["Network ports"]["rows"] == [] and "HTTP 403" in by["Network ports"]["note"]  # one failed read loses nothing else
            assert by["Running processes"]["rows"][0]["name"] == "sshd" and by["Local users"]["rows"][0]["name"] == "ana.diaz"
            assert "pw-wazuh" not in str((ev.sections, ev.device, ev.detail))

            # ── never-query list, not found, and two agents with the same name ──
            calls = len(idx.calls)
            statuses, ev = await pull("dc-01")
            assert statuses == {"failed"} and ev.status == "skipped" and len(idx.calls) == calls
            _, ev = await pull("ws-99")
            assert ev.status == "not_found"
            idx.agents = [_agent("ws-99", "007"), _agent("WS-99.other.example", "008")]
            _, ev = await pull("ws-99")
            assert ev.status == "ambiguous" and [r["id"] for r in ev.sections[0]["rows"]] == ["007", "008"]
        finally:
            await db.rollback()
            await db.execute(delete(DeviceEvidence).where(DeviceEvidence.tenant_id == tid))
            await db.execute(delete(Workflow).where(Workflow.tenant_id == tid))  # runs and steps cascade
            await db.execute(delete(Alert).where(Alert.tenant_id == tid))
            await db.execute(delete(CaseAsset).where(CaseAsset.tenant_id == tid))
            await db.execute(delete(TenantSecret).where(TenantSecret.tenant_id == tid))
            await db.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
            await db.execute(delete(Case).where(Case.tenant_id == tid))
            await db.execute(delete(User).where(User.id == uid))
            await db.execute(delete(Tenant).where(Tenant.id == tid))
            await db.commit()
    await engine.dispose()


def test_wazuh_templates_run_through_the_engine(monkeypatch):
    asyncio.run(_scenario(monkeypatch))


def test_a_private_root_is_added_not_swapped_in():
    import certifi  # the public roots stay trusted: a pasted root must not replace them
    ctx = wfhttp.trust_ca(open(certifi.where()).read().split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n")
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname and not ctx.verify_flags & ssl.VERIFY_X509_STRICT
