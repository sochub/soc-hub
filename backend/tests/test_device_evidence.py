"""Device evidence as workflows. No live tenant: the four templates run through the real workflow engine against
tool answers written from each vendor's published API. Covered: identify (exact name, not a prefix), not found,
ambiguous, offline, per-OS queries within the hourly limit, every paging scheme, retries, rate limits, a failed
read that does not lose the rest, the never-query list (by name and by resolved device), storage and audit."""
import asyncio
import secrets
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import delete, select

import app.tasks.workflows as tw
from app.core.security import get_password_hash
from app.db.session import AsyncSessionLocal, engine
from app.device_evidence import config as dc
from app.device_evidence import service
from app.models.audit_log import AuditLog
from app.models.case import Case
from app.models.case_asset import CaseAsset
from app.models.device_evidence import DeviceEvidence
from app.models.tenant import Tenant
from app.models.tenant_secret import TenantSecret
from app.models.user import User
from app.models.workflow import Workflow, WorkflowRun
from app.utils.crypto import encrypt
from app.workflows import runtime
from app.workflows import templates as tpl
from app.workflows.nodes import RetryableNodeError
from app.workflows.nodes import device as dev
from app.workflows.nodes import http as wfhttp
from tests.audit_fixtures import hdr, run

PARAMS = {"FLEET_HOST": "fleet.example.com", "FALCON_API_HOST": "api.eu-1.crowdstrike.com",
          "AZURE_TENANT_ID": "11111111-2222-3333-4444-555555555555", "DEFENDER_API_HOST": "api.security.microsoft.com",
          "S1_CONSOLE": "usea1-acme.sentinelone.net"}
SECRETS = {"FLEET_API_TOKEN": ["fleet.example.com"], "FALCON_CLIENT_ID": ["api.eu-1.crowdstrike.com"],
           "FALCON_CLIENT_SECRET": ["api.eu-1.crowdstrike.com"], "S1_API_TOKEN": ["usea1-acme.sentinelone.net"],
           "DEFENDER_CLIENT_ID": ["login.microsoftonline.com", "api.security.microsoft.com"],
           "DEFENDER_CLIENT_SECRET": ["login.microsoftonline.com", "api.security.microsoft.com"]}
TEMPLATES = ("device-evidence-fleet", "device-evidence-crowdstrike", "device-evidence-defender", "device-evidence-sentinelone")


def test_query_sets_are_per_os_and_read_only():
    for os_name in dc.OSES:
        assert all(os_name in q["platforms"] and q["sql"].lower().startswith("select") for q in dc.queries_for({}, os_name))
    windows = {q["name"] for q in dc.queries_for({}, "windows")}
    assert {"Services", "Scheduled tasks", "Run keys"} <= windows and "Systemd units" not in windows
    assert "Launch agents and daemons" in {q["name"] for q in dc.queries_for({}, "macos")} and dc.queries_for({}, "other") == []
    own = "## Mine | linux\nSELECT 1"
    assert [q["name"] for q in dc.queries_for({"queries": own}, "linux")] == ["Mine"] and dc.queries_for({"queries": own}, "windows") == []
    for bad in ("## X | solaris\nSELECT 1", "## X | linux\nDROP TABLE x", "## X | linux\nSELECT 1; SELECT 2", "SELECT 1"):
        with pytest.raises(ValueError):
            dc.parse_queries(bad)
    assert dc.os_family("darwin") == "macos" and dc.os_family("Windows10") == "windows" and dc.os_family("ubuntu") == "linux"
    cfg = dc.validate({"never_query": ["DC-*", "pay-db-01"]})
    assert dc.never_query(cfg, "dc-01.corp.example") and dc.never_query(cfg, "PAY-DB-01") and not dc.never_query(cfg, "ws-12")


def test_evidence_is_cut_to_size_and_names_match_exactly():
    assert dev._same_host("WS-12.corp.example", "ws-12") and dev._same_host("ws-12", "WS-12.corp.example")
    assert not dev._same_host("ws-120.corp.example", "ws-12") and not dev._same_host(None, "ws-12")
    # two full names, or two addresses, that only share the part before the first dot are different hosts
    assert not dev._same_host("srv-01.paris.example", "srv-01.berlin.example") and not dev._same_host("10.9.9.9", "10.0.0.5")
    assert dev._same_host("SRV-01.berlin.example.", "srv-01.berlin.example") and dev._same_host("10.0.0.5", "10.0.0.5")
    s = dev._section({"title": "T", "rows": [{"threatInfo": {"threatName": "x" * 999}, "indicators": [{"description": "a"}, {"description": "b"}]}] * 80,
                      "keys": ["threatInfo.threatName", "indicators.description"]})
    assert len(s["rows"]) == dev.ROWS and s["truncated"] and len(s["rows"][0]["threatName"]) == dev.CELL
    assert s["rows"][0]["description"] == "a, b" and dev._section({"rows": []}) is None
    got = dev._query_sections({"step": "run", "rows": "rows", "queries": [{"name": "Processes"}, {"name": "Cron"}, {"name": "Rpm"}], "results": [
        {"index": 0, "steps": {"run": {"status": 200, "body": {"rows": [{"pid": "1"}]}}}},
        {"index": 1, "steps": {"run": {"status": 200, "body": {"error": "no such table: crontab; DROP"}}}},
        {"index": 2, "steps": {"run": {"error": "request failed"}}}]})
    assert [(x["title"], len(x["rows"])) for x in got] == [("Processes", 1), ("Cron", 0), ("Rpm", 0)]
    assert "could not run this query" in got[1]["note"] and "DROP" not in got[1]["note"] and "could not be run" in got[2]["note"]


class Tools:
    """Scripted endpoint tools: routes map (host, "METHOD path") to a function of (query, body) -> (status, body[, headers])."""

    def __init__(self):
        self.calls, self.fail_once = [], set()
        self.routes = {}

    async def send(self, url, method, headers, body, pinned_ip, secret=False, timeout=15):
        parts = urlsplit(url)
        key = (parts.hostname, f"{method} {parts.path}")
        self.calls.append((parts.hostname, method, parts.path, parse_qs(parts.query), headers, timeout))
        if key in self.fail_once:  # a timeout or 5xx: the engine tries the step again
            self.fail_once.discard(key)
            raise RetryableNodeError("HTTP 503 from <redacted url>")
        if key not in self.routes:
            return {"status": 404, "headers": {}, "body": {}}
        status, data, *rest = self.routes[key](parse_qs(parts.query), body)
        if status >= 500:
            raise RetryableNodeError(f"HTTP {status} from <redacted url>")
        return {"status": status, "headers": rest[0] if rest else {}, "body": data}

    def paths(self, host):
        return [c[2] for c in self.calls if c[0] == host]


def _tools():
    t = Tools()
    fleet, falcon, mde, s1 = PARAMS["FLEET_HOST"], PARAMS["FALCON_API_HOST"], PARAMS["DEFENDER_API_HOST"], PARAMS["S1_CONSOLE"]
    ws12 = {"id": 7, "hostname": "ws-12.corp.example", "platform": "ubuntu", "os_version": "Ubuntu 24.04", "status": "online",
            "seen_time": "2026-11-20T09:00:00Z", "primary_ip": "10.1.2.3", "hardware_serial": "SN1"}
    filler = [{"id": 1000 + i, "hostname": f"ws-12{i}.corp.example", "platform": "windows", "status": "online"} for i in range(50)]
    limited = iter([(429, {}, {"retry-after": "0"})])
    t.routes.update({
        (fleet, "GET /api/v1/fleet/hosts"): lambda q, b: (200, {"hosts": {"0": filler, "1": [ws12]}.get(q["page"][0], [])}),
        (fleet, "GET /api/v1/fleet/hosts/7"): lambda q, b: (200, {"host": {"policies": [
            {"name": "Disk encrypted", "response": "fail"}, {"name": "Firewall on", "response": "pass"}]}}),
        (fleet, "GET /api/v1/fleet/hosts/7/software"): lambda q, b: (200, {"software": [
            {"name": "openssl", "version": "3.0.1", "vulnerabilities": [{"cve": "CVE-2026-0001"}]}]}),
        (fleet, "POST /api/v1/fleet/hosts/7/query"): lambda q, b: next(limited, None) or (
            (200, {"error": "no such table"}) if "process_open_sockets" in b["query"] else (200, {"status": "online", "rows": [{"pid": "1", "name": "systemd"}]})),
        (falcon, "POST /oauth2/token"): lambda q, b: (200, {"access_token": "tok-falcon", "expires_in": 1799}),
        (falcon, "GET /devices/queries/devices/v1"): lambda q, b: (200, {"resources": ["aid1"], "meta": {"pagination": {"total": 1}}}),
        (falcon, "POST /devices/entities/devices/v2"): lambda q, b: (200, {"resources": [{
            "device_id": "aid1", "hostname": "WS-12", "platform_name": "Linux", "os_version": "Ubuntu 24.04",
            "last_seen": "2026-11-20T09:00:00Z", "local_ip": "10.1.2.3", "status": "normal", "last_login_user": "ana"}]}),
        (falcon, "GET /alerts/queries/alerts/v2"): lambda q, b: (200, {
            "resources": [f"a{i}" for i in range(150)][int(q["offset"][0]):int(q["offset"][0]) + 100], "meta": {"pagination": {"total": 150}}}),
        (falcon, "POST /alerts/entities/alerts/v2"): lambda q, b: (200, {"resources": [{
            "created_timestamp": "2026-11-20T09:03:00Z", "display_name": "Suspicious shell", "severity_name": "High",
            "cmdline": "bash -c curl", "parent_details": {"filename": "sshd"},
            "network_accesses": [{"remote_address": "203.0.113.77", "remote_port": 443}]}]}),
        ("login.microsoftonline.com", f"POST /{PARAMS['AZURE_TENANT_ID']}/oauth2/v2.0/token"): lambda q, b: (200, {"access_token": "tok-mde", "expires_in": 3600}),
        (mde, "GET /api/machines"): lambda q, b: (200, {"value": [
            {"id": "m1", "computerDnsName": "ws-12.corp.example", "osPlatform": "Linux", "healthStatus": "Active", "lastSeen": "2026-11-20T09:00:00Z"},
            {"id": "m2", "computerDnsName": "ws-120.corp.example", "osPlatform": "Windows11"}]}),
        (mde, "GET /api/machines/m1/logonusers"): lambda q, b: (200, {"value": [{"accountName": "ana", "accountDomain": "CORP"}]}),
        (mde, "GET /api/machines/m1/alerts"): lambda q, b: (200, {"value": [
            {"alertCreationTime": "2999-01-01T00:00:00Z", "title": "new"}, {"alertCreationTime": "2001-01-01T00:00:00Z", "title": "old"}],
            "@odata.nextLink": f"https://{mde}/api/machines/m1/alerts-next"}),
        (mde, "GET /api/machines/m1/alerts-next"): lambda q, b: (200, {"value": [{"alertCreationTime": "2999-01-02T00:00:00Z", "title": "page two"}],
                                                                      "@odata.nextLink": "https://evil.example/steal"}),
        (mde, "GET /api/machines/m1/software"): lambda q, b: (500, {}),
        (mde, "GET /api/machines/m1/vulnerabilities"): lambda q, b: (200, {"value": [{"name": "CVE-2026-0001", "severity": "High"}]}),
        (s1, "GET /web/api/v2.1/agents"): lambda q, b: (200, {"data": [{"id": "a1", "computerName": "WS-12", "osType": "linux", "isActive": False,
                                                                        "lastActiveDate": "2026-11-19T00:00:00Z"}], "pagination": {"nextCursor": None}}),
        (s1, "GET /web/api/v2.1/threats"): lambda q, b: (200, {
            None: {"data": [{"threatInfo": {"threatName": "Mimikatz"}}], "pagination": {"nextCursor": "c2"}},
            "c2": {"data": [{"threatInfo": {"threatName": "Rubeus"}}], "pagination": {"nextCursor": None}}}[q.get("cursor", [None])[0]]),
        (s1, "GET /web/api/v2.1/agents/applications"): lambda q, b: (200, {"data": [{"name": "Zoom", "installedDate": "2026-11-01"}]}),
    })
    t.fail_once.add((falcon, "GET /alerts/queries/alerts/v2"))
    return t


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
        assert n < 2000, "runs did not settle"


async def _scenario(monkeypatch):
    q, tools = _queue(monkeypatch), _tools()
    monkeypatch.setattr(wfhttp, "_send", tools.send)
    monkeypatch.setattr(wfhttp, "assert_url_allowed", lambda url, allowlist: None)
    wfhttp._TOKENS.clear()
    tpl.reset_cache()
    h = secrets.token_hex(3)
    async with AsyncSessionLocal() as db:
        t = Tenant(name="dev-ev", slug=f"dev-ev-{h}", device_sources={"never_query": ["dc-*"], "live_queries_per_hour": 3})
        u = User(email=f"dev-ev-{h}@example.test", hashed_password=get_password_hash(secrets.token_hex(8)), is_active=True)
        db.add_all([t, u])
        await db.flush()
        tid, uid = t.id, u.id
        case = Case(title="Suspicious shell on ws-12", tenant_id=tid, tags=[])
        db.add(case)
        await db.flush()
        cid = case.id
        try:
            for name, hosts in SECRETS.items():
                db.add(TenantSecret(tenant_id=tid, name=name, value_enc=encrypt(f"val-{name}"), allowed_hosts=hosts))
            by_key = {x["key"]: x for x in tpl.load_templates()}
            for key in TEMPLATES:
                out = tpl.apply_params(by_key[key], PARAMS)
                db.add(Workflow(tenant_id=tid, name=by_key[key]["name"], enabled=True, trigger_type="manual",
                                graph=out["graph"], version=1, created_by=uid))
            assets = {n: CaseAsset(case_id=cid, tenant_id=tid, name=n, asset_type=kind) for n, kind in
                      (("WS-12", "host"), ("dc-01", "host"), ("10.9.9.9", "ip"), ("ws-99", "host"), ("srv-01.berlin.example", "host"))}
            db.add_all(assets.values())
            await db.commit()
            aid = {n: a.id for n, a in assets.items()}
            assert len(await service.evidence_workflows(db, tid)) == 4

            async def pull(name):
                async with AsyncSessionLocal() as s:
                    c, a = await s.get(Case, cid), await s.get(CaseAsset, aid[name])
                    runs = await service.start(s, case=c, asset=a, user_id=uid)
                    await s.commit()
                    service.queue(runs)
                    ids = [r.id for r in runs]
                await _drain(q)
                async with AsyncSessionLocal() as s:
                    statuses = dict((await s.execute(select(WorkflowRun.id, WorkflowRun.status).where(WorkflowRun.id.in_(ids)))).all())
                    rows = {r.tool: r for r in await service.latest(s, tid, cid) if r.asset_id == aid[name]}
                return statuses, rows

            # ── one host, four tools ──
            statuses, ev = await pull("WS-12")
            assert set(statuses.values()) == {"succeeded"}, statuses
            assert {k: v.status for k, v in ev.items()} == {
                "Fleet": "ok", "CrowdStrike Falcon": "ok", "Microsoft Defender": "ok", "SentinelOne": "offline"}

            fleet = ev["Fleet"]
            assert fleet.device["os"] == "linux" and fleet.device["hostname"] == "ws-12.corp.example"  # found on page two, by exact name
            by = {s["title"]: s for s in fleet.sections}
            assert [r["name"] for r in by["Policies failing"]["rows"]] == ["Disk encrypted"]
            assert by["Software with known vulnerabilities"]["rows"][0]["cve"] == "CVE-2026-0001"
            linux = [x["name"] for x in dc.queries_for({}, "linux")]
            assert fleet.live_queries == 3 and fleet.queries[2:] == linux[:3]  # the hourly limit of 3 held
            assert "9 live queries not run" in fleet.detail and by[linux[0]]["rows"] == [{"pid": "1", "name": "systemd"}]
            assert "could not run this query" in by["Network connections"]["note"]  # one failing query loses nothing else
            asked = [c for c in tools.calls if c[2].endswith("/query")]
            assert len(asked) == 4 and all(c[5] == 30 for c in asked)  # 3 queries, one of them retried after a 429
            assert [c[3]["page"][0] for c in tools.calls if c[2] == "/api/v1/fleet/hosts"] == ["0", "1"]

            falcon = ev["CrowdStrike Falcon"]
            row = falcon.sections[0]["rows"][0]
            assert (falcon.device["user"], falcon.device["healthy"], row["cmdline"], row["remote_address"]) == ("ana", True, "bash -c curl", "203.0.113.77")
            offsets = [c[3]["offset"][0] for c in tools.calls if c[2] == "/alerts/queries/alerts/v2"]
            assert offsets == ["0", "0", "100"]  # the first try failed with a 503 and the step was run again; then two pages
            assert "hostname:'WS-12'" in [c for c in tools.calls if c[2] == "/devices/queries/devices/v1"][0][3]["filter"][0]

            mde = {s["title"]: s for s in ev["Microsoft Defender"].sections}
            assert ev["Microsoft Defender"].device["id"] == "m1"  # ws-120 starts with the same letters and is another host
            assert [r["title"] for r in mde["Alerts on the device"]["rows"]] == ["new", "page two"] and mde["Alerts on the device"]["truncated"]
            assert "evil.example" not in {c[0] for c in tools.calls}  # a next link to another host is not followed
            assert mde["Installed software"]["rows"] == [] and "could not be read" in mde["Installed software"]["note"]
            assert mde["Known vulnerabilities"]["rows"][0]["name"] == "CVE-2026-0001" and ev["Microsoft Defender"].device["user"] == "ana"
            assert len([p for p in tools.paths(PARAMS["DEFENDER_API_HOST"]) if p.endswith("/software")]) == 3  # tried, then twice more

            s1 = ev["SentinelOne"]
            assert "offline, last seen 2026-11-19" in s1.detail and [r["threatName"] for r in s1.sections[0]["rows"]] == ["Mimikatz", "Rubeus"]
            assert (await db.get(CaseAsset, aid["WS-12"], populate_existing=True)).os == "linux"
            audit = (await db.execute(select(AuditLog.changes).where(
                AuditLog.tenant_id == tid, AuditLog.action == "device_evidence_pulled"))).scalars().all()
            assert {a["tool"] for a in audit} == set(ev) and all(a["asset"] == "WS-12" for a in audit)
            for secret_value in ("val-FLEET_API_TOKEN", "tok-falcon", "val-S1_API_TOKEN"):  # nothing stored carries a credential
                assert secret_value not in str([(e.sections, e.device, e.detail) for e in ev.values()])

            # ── the limit is used up: evidence without any live query ──
            before = len([c for c in tools.calls if c[2].endswith("/query")])
            _, ev = await pull("WS-12")
            assert ev["Fleet"].status == "ok" and ev["Fleet"].live_queries == 0 and "12 live queries not run" in ev["Fleet"].detail
            assert len([c for c in tools.calls if c[2].endswith("/query")]) == before

            # ── a host on the never-query list: refused before any tool is asked ──
            calls = len(tools.calls)
            statuses, ev = await pull("dc-01")
            assert set(statuses.values()) == {"failed"} and {e.status for e in ev.values()} == {"skipped"} and len(tools.calls) == calls
            # ... and not reachable through its address: the list is enforced on the device a lookup returns
            tools.routes[(PARAMS["FLEET_HOST"], "GET /api/v1/fleet/hosts")] = lambda q_, b: (200, {"hosts": [
                {"id": 9, "hostname": "dc-01.corp.example", "primary_ip": "10.9.9.9", "status": "online", "platform": "windows"}]
                if q_["page"][0] == "0" else []})
            _, ev = await pull("10.9.9.9")
            assert ev["Fleet"].status == "skipped" and ev["Fleet"].device is None and ev["Fleet"].sections == []
            assert "/api/v1/fleet/hosts/9" not in tools.paths(PARAMS["FLEET_HOST"])  # only the lookup ran

            # ── not found, and two devices with the same name ──
            tools.routes[(PARAMS["FALCON_API_HOST"], "POST /devices/entities/devices/v2")] = lambda q_, b: (200, {"resources": [
                {"device_id": "x1", "hostname": "ws-99"}, {"device_id": "x2", "hostname": "WS-99.other.example"}]})
            _, ev = await pull("ws-99")
            assert ev["Fleet"].status == "not_found" and ev["SentinelOne"].status == "not_found"
            assert ev["CrowdStrike Falcon"].status == "ambiguous" and len(ev["CrowdStrike Falcon"].sections[0]["rows"]) == 2
            assert "2 devices match" in ev["CrowdStrike Falcon"].detail

            # ── the same short name in another domain is another host: nothing is read from it ──
            machines = [{"id": "m3", "computerDnsName": "srv-01.paris.example", "osPlatform": "Linux"}]
            tools.routes[(PARAMS["DEFENDER_API_HOST"], "GET /api/machines")] = lambda q_, b: (200, {"value": machines})
            _, ev = await pull("srv-01.berlin.example")
            assert ev["Microsoft Defender"].status == "not_found"
            machines.append({"id": "m4", "computerDnsName": "srv-01.berlin.example", "osPlatform": "Linux"})
            _, ev = await pull("srv-01.berlin.example")  # ... and does not make the right one ambiguous
            assert ev["Microsoft Defender"].status == "ok" and ev["Microsoft Defender"].device["id"] == "m4"
            assert not [p for p in tools.paths(PARAMS["DEFENDER_API_HOST"]) if "/m3" in p]

            # ── AI triage starts pulls only for hosts without recent evidence ──
            assert await service.pull_for_case(db, await db.get(Case, cid), wait=0) == 0
            await db.execute(delete(DeviceEvidence).where(DeviceEvidence.asset_id == aid["ws-99"]))
            await db.commit()
            assert await service.pull_for_case(db, await db.get(Case, cid), wait=0) == 4
            await _drain(q)
            triage = [r for r in await service.latest(db, tid, cid) if r.asset_id == aid["ws-99"]]
            assert len(triage) == 4 and {r.trigger for r in triage} == {"triage"}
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


def test_templates_run_through_the_engine(monkeypatch):
    asyncio.run(_scenario(monkeypatch))


def test_settings_and_pull_api():
    async def body(c, w):
        admin, analyst, base = hdr(w, "admin"), hdr(w, "analyst"), "/api/v1/device-evidence"
        assert (await c.get(f"{base}/settings", headers=analyst)).status_code == 403
        got = (await c.get(f"{base}/settings", headers=admin)).json()
        assert got["never_query"] == [] and got["live_queries_per_hour"] == dc.DEFAULT_CAP and got["workflows"] == []
        assert not got["custom_queries"] and "## Running processes" in got["queries"]
        bad = await c.put(f"{base}/settings", headers=admin, json={"queries": "## X | linux\nDROP TABLE x"})
        assert bad.status_code == 422 and "SELECT" in bad.json()["detail"]
        saved = await c.put(f"{base}/settings", headers=admin, json={"never_query": ["DC-*"], "live_queries_per_hour": 5, "queries": got["queries"]})
        assert saved.status_code == 200 and saved.json()["never_query"] == ["dc-*"] and not saved.json()["custom_queries"]
        async with AsyncSessionLocal() as db:
            asset = CaseAsset(case_id=w.case, tenant_id=w.ta, name="ws-12", asset_type="host")
            db.add(asset)
            await db.commit()
            asset_id = asset.id
        url = f"{base}/cases/{w.case}/assets/{asset_id}/pull"
        assert (await c.post(url, headers=analyst)).status_code == 409  # no device evidence workflow enabled
        listed = (await c.get(f"{base}/cases/{w.case}", headers=analyst)).json()
        assert listed == {"workflows": [], "running": 0, "evidence": []}
        assert (await c.get(f"{base}/cases/{w.case}", headers=hdr(w, "admin_b"))).status_code == 404
        assert (await c.post(url, headers=hdr(w, "admin_b"))).status_code == 404
        async with AsyncSessionLocal() as db:  # rows the shared cleanup does not know about
            await db.execute(delete(CaseAsset).where(CaseAsset.case_id == w.case))
            (await db.get(Tenant, w.ta)).device_sources = None
            await db.commit()
    run(body)
