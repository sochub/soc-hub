"""Wazuh 5 templates (findings pull, device evidence) through the real workflow engine, against answers shaped like
the documents a Wazuh 5.0 indexer returns. Also: a root pasted without its line breaks is still read."""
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


# ── device evidence ──

def _agent(aid, name, cluster="wazuh", **doc):
    """An inventory document: every one carries its agent and cluster, none the agent's address."""
    return {"wazuh": {"agent": {"id": aid, "name": name, "version": "v5.0.0", "groups": ["default"],
                                "host": {"architecture": "x86_64", "hostname": name,
                                         "os": {"name": "Ubuntu", "platform": "ubuntu", "type": "linux", "version": "22.04.5 LTS (Jammy Jellyfish)"}}},
                      "cluster": {"name": cluster}}, **doc}


def _field(doc, path):
    for part in path.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _matches(q, doc):
    """The few query types the template uses, as the indexer answers them: a field it does not have matches nothing."""
    (kind, spec), = q.items()
    if kind == "bool":
        return all(_matches(f, doc) for f in spec.get("filter", [])) and \
            (not spec.get("should") or any(_matches(f, doc) for f in spec["should"]))
    (path, want), = spec.items()
    fold = isinstance(want, dict) and want.get("case_insensitive")
    want, have = (want["value"] if isinstance(want, dict) else want), _field(doc, path)
    if have is None:
        return False
    have, want = (str(have).lower(), str(want).lower()) if fold else (str(have), str(want))
    return have == want if kind == "term" else have.startswith(want)


class Inventory:
    def __init__(self, **indices):
        self.indices, self.calls, self.status = indices, [], {}   # status: index -> HTTP status to answer instead

    async def send(self, url, method, headers, body, pinned_ip, secret=False, timeout=15, verify=True):
        index = urlsplit(url).path[1:].removesuffix("/_search").replace("wazuh-states-", "").replace("inventory-", "")
        self.calls.append((index, method, body))
        for name in index.split(","):   # one search over several indices fails when one of them does
            if name in self.status or name not in self.indices:
                return {"status": self.status.get(name, 404), "headers": {}, "body": {"error": "indexer says no"}}
        found = [d for name in index.split(",") for d in self.indices[name] if _matches(body["query"], d)]
        return {"status": 200, "headers": {}, "body": {"hits": {"total": {"value": len(found)}, "hits": [
            {"_id": str(i), "_source": d} for i, d in enumerate(found[:body["size"]])]}}}


async def _evidence(monkeypatch, idx, pulls, never_query=()):
    """One pull per (asset name, asset type): its run's status and the evidence row it stored."""
    q = _queue(monkeypatch)
    monkeypatch.setattr(wfhttp, "_send", idx.send)
    monkeypatch.setattr(wfhttp, "assert_url_allowed", lambda url, allowlist: None)
    monkeypatch.setattr(wfhttp, "trust_ca", lambda pem: "CTX")
    tpl.reset_cache()
    h, got = secrets.token_hex(3), []
    async with AsyncSessionLocal() as db:
        t = Tenant(name="wf-wazuh5-ev", slug=f"wf-wazuh5-ev-{h}", device_sources={"never_query": list(never_query)})
        u = User(email=f"wf-wazuh5-ev-{h}@example.test", hashed_password=get_password_hash(secrets.token_hex(8)), is_active=True)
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
            out = tpl.apply_params(tpl.get_template("device-evidence-wazuh5"), PARAMS)
            db.add(Workflow(tenant_id=tid, name=out["name"], enabled=True, trigger_type=out["trigger_type"],
                            trigger_filter=out["trigger_filter"], graph=out["graph"], version=1, created_by=uid))
            await db.commit()
            for name, kind in pulls:
                asset = CaseAsset(case_id=cid, tenant_id=tid, name=name, asset_type=kind)
                db.add(asset)
                await db.flush()
                runs = await service.start(db, case=await db.get(Case, cid), asset=asset, user_id=uid)
                await db.commit()
                assert len(runs) == 1
                service.queue(runs)
                await _drain(q)
                run = await db.get(WorkflowRun, runs[0].id, populate_existing=True)
                ev = next(r for r in await service.latest(db, tid, cid) if r.asset_id == asset.id)
                got.append((run.status, SimpleNamespace(**service.out(ev))))
            return got
        finally:
            await db.rollback()
            await db.execute(delete(DeviceEvidence).where(DeviceEvidence.tenant_id == tid))
            await db.execute(delete(Workflow).where(Workflow.tenant_id == tid))  # runs and steps cascade
            await db.execute(delete(CaseAsset).where(CaseAsset.tenant_id == tid))
            await db.execute(delete(TenantSecret).where(TenantSecret.tenant_id == tid))
            await db.execute(delete(AuditLog).where(AuditLog.tenant_id == tid))
            await db.execute(delete(Case).where(Case.tenant_id == tid))
            await db.execute(delete(User).where(User.id == uid))
            await db.execute(delete(Tenant).where(Tenant.id == tid))
            await db.commit()
            await engine.dispose()


def _inventory():
    ws12, other = ("001", "ws-12"), ("001", "srv-db-01", "branch")   # both clusters have an agent 001
    return Inventory(
        # 60 agents that start with the same letters come first: a lookup by "ws-12*" would never reach ws-12
        system=[_agent(f"{100 + i}", f"ws-12{i:02d}") for i in range(60)] + [_agent(*ws12), _agent(*other)],
        hardware=[_agent(*ws12), _agent(*other)],
        networks=[_agent(*ws12, network={"ip": "10.0.0.12"}), _agent(*ws12, network={"ip": "10.0.0.12"}),  # a bond: one address twice
                  _agent(*ws12, network={"ip": "172.17.0.1"}), _agent(*other, network={"ip": "172.17.0.1"}),
                  _agent(*other, network={"ip": "10.9.0.5"})],
        vulnerabilities=[_agent(*ws12, vulnerability={"id": f"CVE-2026-{i:04d}", "severity": "High", "score": {"base": 8.1}},
                                package={"name": "openssl", "version": "3.0.2"}) for i in range(60)]
        + [_agent(*other, vulnerability={"id": "CVE-OTHER-HOST"})],
        ports=[_agent(*ws12, source={"ip": "0.0.0.0", "port": 22}, process={"name": "sshd", "pid": 35})],
        processes=[_agent(*ws12, process={"pid": 35, "name": "sshd", "parent": {"pid": 1}}), _agent(*other, process={"pid": 9, "name": "postgres"})],
        users=[_agent(*ws12, user={"name": "ana.diaz", "roles": ["sudo"], "last_login": "2026-12-19T08:00:00.000Z"}, login={"status": True})])


def test_evidence_template_is_valid_and_read_only():
    tpl.reset_cache()
    out = tpl.apply_params(tpl.get_template("device-evidence-wazuh5"), PARAMS)
    assert validate_graph(out["graph"], out["trigger_type"]) == []
    http = [n["config"] for n in out["graph"]["nodes"] if n["type"] == "http_request"]
    assert len(http) == 5 and all(c["url"].startswith(f"https://{HOST}:9200/") and c["url"].endswith("/_search") for c in http)
    assert all(s["hosts"] == [HOST] for s in out["secrets"])
    assert {n["config"]["tool"] for n in out["graph"]["nodes"] if "tool" in n["config"]} == {"Wazuh 5"}  # a 4.x pull does not hide it


def test_evidence_is_read_for_that_agent_in_its_cluster(monkeypatch):
    idx = _inventory()
    idx.status["ports"] = 403
    (status, ev), (_, by_ip) = asyncio.run(_evidence(monkeypatch, idx, [("WS-12.corp.example", "host"), ("10.0.0.12", "ip")]))
    assert status == "succeeded" and (ev.tool, ev.status) == ("Wazuh 5", "ok")
    assert (ev.device["id"], ev.device["hostname"], ev.device["os"], ev.device["os_version"], ev.device["ip"]) == (
        "001", "ws-12", "linux", "Ubuntu 22.04.5 LTS (Jammy Jellyfish)", None)
    by = {s["title"]: s for s in ev.sections}
    vuln = by["Open vulnerabilities"]
    assert len(vuln["rows"]) == 50 and vuln["truncated"] and vuln["rows"][0]["name"] == "openssl"
    assert "CVE-OTHER-HOST" not in str(ev.sections) and [r["name"] for r in by["Running processes"]["rows"]] == ["sshd"]
    assert by["Network ports"]["rows"] == [] and "HTTP 403" in by["Network ports"]["note"]   # one failed read loses nothing else
    user = by["Local users"]["rows"][0]
    assert (user["name"], user["roles"], user["last_login"]) == ("ana.diaz", "sudo", "2026-12-19T08:00:00.000Z")
    assert "pw-wazuh" not in str(ev) and "indexer says no" not in str(ev)
    # an IP asset: the same agent, found by the address of one of its interfaces
    assert by_ip.status == "ok" and (by_ip.device["hostname"], by_ip.device["ip"]) == ("ws-12", "10.0.0.12")
    assert [c[0] for c in idx.calls] == ["system,hardware", "vulnerabilities", "ports", "processes", "users",
                                         "networks", "vulnerabilities", "ports", "processes", "users"]
    assert {c[1] for c in idx.calls} == {"POST"}


def test_evidence_is_not_read_for_an_unclear_or_refused_host(monkeypatch):
    idx = _inventory()
    for index in ("system", "hardware"):
        idx.indices[index] += [_agent("007", "ws-99"), _agent("007", "WS-99.branch.example", "branch")]
    pulls = [("ws-404", "host"), ("10.1.1.1", "ip"), ("ws-99", "host"), ("172.17.0.1", "ip"), ("srv-db-01", "host"), ("10.9.0.5", "ip")]
    got = asyncio.run(_evidence(monkeypatch, idx, pulls, never_query=["srv-db-*"]))
    gone, no_ip, twins, docker, refused, refused_ip = [ev for _, ev in got]
    assert gone.status == "not_found" and gone.detail == "no agent named ws-404 in Wazuh 5"
    assert no_ip.status == "not_found" and no_ip.detail == "no agent with the address 10.1.1.1 in Wazuh 5"
    # the same agent id in two clusters is two agents
    assert twins.status == "ambiguous" and [(r["id"], r["wazuh_cluster_name"]) for r in twins.sections[0]["rows"]] == [("007", "branch"), ("007", "wazuh")]
    # so is an address that two clusters use; one of them is on the never-query list, so the pull is refused
    assert docker.status == refused.status == refused_ip.status == "skipped"
    assert [got[i][0] for i in (3, 4, 5)] == ["failed"] * 3
    assert {c[0] for c in idx.calls} == {"system,hardware", "networks"}   # nothing was read about any of them


def test_a_host_is_found_before_the_vulnerability_feed_is_loaded(monkeypatch):
    """Wazuh 5 holds back the system inventory (and has no vulnerabilities) until its feed is loaded."""
    idx = _inventory()
    idx.indices["system"], idx.indices["vulnerabilities"] = [], []
    (_, ev), = asyncio.run(_evidence(monkeypatch, idx, [("ws-12", "host")]))
    assert ev.status == "ok" and ev.device["id"] == "001" and ev.device["os"] == "linux"
    vuln = next(s for s in ev.sections if s["title"] == "Open vulnerabilities")
    assert vuln["rows"] == [] and "has not run" in vuln["note"]   # an empty list is not "no vulnerabilities"


def test_a_failed_lookup_is_an_error_not_a_missing_host(monkeypatch):
    idx = _inventory()
    del idx.indices["system"]   # a 4.x indexer: its index has another name
    idx.status["networks"] = 403
    (_, missing), (_, denied) = asyncio.run(_evidence(monkeypatch, idx, [("ws-12", "host"), ("10.0.0.12", "ip")]))
    assert missing.status == denied.status == "error"
    assert "HTTP 404" in missing.detail and "HTTP 403" in denied.detail
