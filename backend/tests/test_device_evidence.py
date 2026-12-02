"""Device evidence from endpoint tools. No live tenant: each tool answers from responses written from its published
API. Covered: identify by name then address, ambiguous and not found, per-OS queries, offline hosts, paging,
retries, rate limits, authorisation errors, the never-query list, the hourly cap, storage and the audit log."""
import asyncio
import json
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

from app.db.session import AsyncSessionLocal
from app.device_evidence import config as dc
from app.device_evidence import http as dhttp
from app.device_evidence import sources
from app.device_evidence.http import Client, ToolError
from app.models.audit_log import AuditLog
from app.models.case_asset import CaseAsset
from app.models.device_evidence import DeviceEvidence
from app.models.tenant import Tenant
from app.models.tenant_secret import TenantSecret
from app.device_evidence import service
from app.utils.crypto import encrypt
from tests.audit_fixtures import hdr, run

SINCE = datetime(2026, 11, 20, tzinfo=timezone.utc)


class Tool:
    """A scripted endpoint tool: routes map "METHOD path" to a function of (query, body) -> (status, json[, headers])."""

    def __init__(self, routes):
        self.routes, self.calls, self.slept = routes, [], []

    async def __call__(self, method, url, headers, body, timeout):
        parts = urlsplit(url)
        self.calls.append((method, parts.path, parse_qs(parts.query), headers, timeout))
        answer = self.routes[f"{method} {parts.path}"](parse_qs(parts.query), body)
        status, data, *rest = answer
        return status, (rest[0] if rest else {}), json.dumps(data).encode()

    async def sleep(self, seconds):
        self.slept.append(seconds)


class Secrets(Client):
    """A client whose secrets and address check need no database."""

    async def secret(self, name, host):
        return f"value-of-{name}"


def client(tool, name="fleet", seconds=40.0):
    return Secrets(None, 1, name, seconds=seconds, transport=tool, sleep=tool.sleep)


def go(coro):
    return asyncio.run(coro)


def test_query_sets_are_per_os_and_read_only():
    for os_name in dc.OSES:
        assert all(os_name in q["platforms"] and q["sql"].lower().startswith("select") for q in dc.queries_for({}, os_name))
    windows = {q["name"] for q in dc.queries_for({}, "windows")}
    assert {"Services", "Scheduled tasks", "Run keys"} <= windows and "Systemd units" not in windows
    assert "Launch agents and daemons" in {q["name"] for q in dc.queries_for({}, "macos")}
    assert dc.queries_for({}, "other") == []
    own = "## Mine | linux\nSELECT 1"
    assert [q["name"] for q in dc.queries_for({"queries": own}, "linux")] == ["Mine"] and dc.queries_for({"queries": own}, "windows") == []
    for bad in ("## X | solaris\nSELECT 1", "## X | linux\nDROP TABLE x", "## X | linux\nSELECT 1; SELECT 2", "SELECT 1"):
        with pytest.raises(ValueError):
            dc.parse_queries(bad)
    assert dc.os_family("darwin") == "macos" and dc.os_family("Windows10") == "windows" and dc.os_family("ubuntu") == "linux"
    cfg = dc.validate({"never_query": ["DC-*", "pay-db-01"]})
    assert dc.never_query(cfg, "dc-01.corp.example") and dc.never_query(cfg, "PAY-DB-01") and not dc.never_query(cfg, "ws-12")
    with pytest.raises(ValueError):
        dc.validate({"fleet": {"enabled": True, "host": "https://fleet.example.com/x"}})


def test_client_retries_rate_limits_and_errors():
    answers = iter([(503, {}), (200, {"ok": 1})])
    tool = Tool({"GET /x": lambda q, b: next(answers)})
    assert go(client(tool).request("GET", "https://fleet.example.com/x", what="x")) == {"ok": 1}
    assert len(tool.calls) == 2 and tool.slept == [dhttp.BACKOFF[0]]  # one retry after a 5xx

    answers = iter([(429, {}, {"Retry-After": "2"}), (200, {"ok": 2})])
    tool = Tool({"GET /x": lambda q, b: next(answers)})
    assert go(client(tool).request("GET", "https://fleet.example.com/x", what="x")) == {"ok": 2} and tool.slept == [2.0]

    cases = [((429, {}, {"Retry-After": "600"}), "rate_limited", 1),   # asked to wait too long: give up now
             ((401, {"message": "bad token abc123"}), "auth", 1),      # not retried
             ((400, {}), "bad_response", 1),
             ((500, {}), "unavailable", dhttp.ATTEMPTS)]               # retried to the limit
    for answer, kind, calls in cases:
        tool = Tool({"GET /x": lambda q, b, a=answer: a})
        with pytest.raises(ToolError) as e:
            go(client(tool).request("GET", "https://fleet.example.com/x?token=s3cret", what="hosts"))
        assert e.value.kind == kind and len(tool.calls) == calls, kind
        assert "s3cret" not in str(e.value) and "abc123" not in str(e.value)  # no URL query, no provider text
    assert go(client(Tool({"GET /x": lambda q, b: (404, {})})).request("GET", "https://f.example.com/x", what="x", missing_ok=True)) is None
    with pytest.raises(ToolError) as e:
        go(client(Tool({}), seconds=-1).request("GET", "https://f.example.com/x", what="x"))
    assert e.value.kind == "deadline"
    with pytest.raises(ToolError):
        go(client(Tool({})).request("GET", "http://f.example.com/x", what="x"))  # https only


def _fleet(online=True, hosts=None):
    host = {"id": 7, "hostname": "ws-12.corp.example", "platform": "ubuntu", "os_version": "Ubuntu 24.04",
            "status": "online" if online else "offline", "seen_time": "2026-11-20T09:00:00Z", "primary_ip": "10.1.2.3",
            "hardware_serial": "SN1"}
    pages = {"0": hosts if hosts is not None else [host], "1": []}
    software = {"0": {"software": [{"name": "openssl", "version": "3.0.1", "vulnerabilities": [{"cve": "CVE-2026-0001"}]}],
                      "meta": {"has_next_results": True}},
                "1": {"software": [{"name": "curl", "version": "8.0", "vulnerabilities": []}], "meta": {"has_next_results": False}}}
    return Tool({
        "GET /api/v1/fleet/hosts": lambda q, b: (200, {"hosts": pages[q["page"][0]]}),
        "GET /api/v1/fleet/hosts/7": lambda q, b: (200, {"host": {"policies": [{"name": "Disk encrypted", "response": "fail"},
                                                                               {"name": "Firewall on", "response": "pass"}]}}),
        "GET /api/v1/fleet/hosts/7/software": lambda q, b: (200, software[q["page"][0]]),
        "POST /api/v1/fleet/hosts/7/query": lambda q, b: (
            (200, {"error": "no such table: rpm_packages"}) if "rpm_packages" in b["query"]
            else (200, {"status": "online", "rows": [{"pid": "1", "name": "systemd"}]})),
    })


def test_fleet_identify_page_and_query_by_os():
    tool = _fleet()
    c, cfg = client(tool), {"host": "fleet.example.com"}
    found = go(sources.fleet_find(c, cfg, "WS-12", None))
    assert [(d["id"], d["os"], d["online"]) for d in found] == [(7, "linux", True)]
    assert tool.calls[0][3]["Authorization"] == "Bearer value-of-FLEET_API_TOKEN"
    queries = dc.queries_for({}, "linux")
    sections, names, live = go(sources.fleet_evidence(c, cfg, found[0], SINCE, queries))
    by = {s["title"]: s for s in sections}
    assert [r["name"] for r in by["Policies failing"]["rows"]] == ["Disk encrypted"]
    assert [r["name"] for r in by["Software with known vulnerabilities"]["rows"]] == ["openssl", "curl"]  # two pages read
    assert live == len(queries) and by["Systemd units"]["rows"] == [{"pid": "1", "name": "systemd"}]
    assert "could not run this query" in by["Installed packages (rpm)"]["note"]  # one failing query loses nothing else
    sent = [json.dumps(c_[2]) for c_ in tool.calls]
    asked = [call for call in tool.calls if call[1].endswith("/query")]
    assert len(asked) == len(queries) and all(call[4] == sources.LIVE_QUERY_TIMEOUT for call in asked) and sent
    # an offline host: what Fleet already holds, and no live query at all
    tool = _fleet(online=False)
    c = client(tool)
    device = go(sources.fleet_find(c, cfg, "ws-12", None))[0]
    sections, _, live = go(sources.fleet_evidence(c, cfg, device, SINCE, queries))
    assert live == 0 and not [call for call in tool.calls if call[1].endswith("/query")] and len(sections) == 2
    # found by address when the name matches nothing
    tool = _fleet()
    assert [d["id"] for d in go(sources.fleet_find(client(tool), cfg, "other-name", "10.1.2.3"))] == [7]


def test_crowdstrike_token_paging_and_alerts():
    ids = [f"aid{i}" for i in range(150)]
    tool = Tool({
        "POST /oauth2/token": lambda q, b: (200, {"access_token": "tok", "expires_in": 1799}),
        "GET /devices/queries/devices/v1": lambda q, b: (200, {"resources": ["aid1"], "meta": {"pagination": {"total": 1}}}),
        "POST /devices/entities/devices/v2": lambda q, b: (200, {"resources": [{
            "device_id": "aid1", "hostname": "WS-12", "platform_name": "Windows", "os_version": "Windows 11",
            "last_seen": "2026-11-20T09:00:00Z", "local_ip": "10.1.2.3", "status": "normal"}]}),
        "GET /alerts/queries/alerts/v2": lambda q, b: (200, {
            "resources": ids[int(q["offset"][0]):int(q["offset"][0]) + 100], "meta": {"pagination": {"total": 150}}}),
        "POST /alerts/entities/alerts/v2": lambda q, b: (200, {"resources": [{
            "created_timestamp": "2026-11-20T09:03:00Z", "display_name": "Suspicious PowerShell", "severity_name": "High",
            "cmdline": "powershell -enc AAAA", "parent_details": {"filename": "winword.exe"},
            "network_accesses": [{"remote_address": "203.0.113.77", "remote_port": 443}]}]}),
    })
    dhttp._TOKENS.clear()
    c, cfg = client(tool, "crowdstrike"), {"host": "api.crowdstrike.com"}
    device = go(sources.crowdstrike_find(c, cfg, "ws-12", None))[0]
    assert (device["id"], device["os"], device["healthy"]) == ("aid1", "windows", True)
    assert "hostname:'ws-12'" in tool.calls[1][2]["filter"][0]
    sections, names, live = go(sources.crowdstrike_evidence(c, cfg, device, SINCE, []))
    row = sections[0]["rows"][0]
    assert (row["parent"], row["network"], live) == ("winword.exe", "203.0.113.77:443", 0)
    offsets = [call[2]["offset"][0] for call in tool.calls if call[1] == "/alerts/queries/alerts/v2"]
    assert offsets == ["0", "100"] and sections[0]["truncated"]  # two pages of ids, 150 alerts > the rows kept
    assert "created_timestamp:>='2026-11-20T00:00:00Z'" in [call for call in tool.calls if call[1] == "/alerts/queries/alerts/v2"][0][2]["filter"][0]
    assert len([call for call in tool.calls if call[1] == "/oauth2/token"]) == 1  # the token is reused
    assert sources._fql("x' OR hostname:*'") == "x OR hostname:*"


def test_defender_next_links_and_sentinelone_cursor():
    tool = Tool({
        "POST /tenant-1/oauth2/v2.0/token": lambda q, b: (200, {"access_token": "tok", "expires_in": 3600}),
        "GET /api/machines": lambda q, b: (200, {"value": [
            {"id": "m1", "computerDnsName": "ws-12.corp.example", "osPlatform": "Windows11", "healthStatus": "Active", "lastSeen": "2026-11-20T09:00:00Z"},
            {"id": "m2", "computerDnsName": "ws-120.corp.example", "osPlatform": "Windows11"}]}),
        "GET /api/machines/m1/logonusers": lambda q, b: (200, {"value": [{"accountName": "ana", "accountDomain": "CORP"}]}),
        "GET /api/machines/m1/alerts": lambda q, b: (200, {"value": [
            {"alertCreationTime": "2026-11-20T09:05:00Z", "title": "new"}, {"alertCreationTime": "2026-10-01T00:00:00Z", "title": "old"}],
            "@odata.nextLink": "https://api.security.microsoft.com/api/machines/m1/alerts2" if "$skip" not in q else None}),
        "GET /api/machines/m1/alerts2": lambda q, b: (200, {"value": [{"alertCreationTime": "2026-11-21T00:00:00Z", "title": "page two"}],
                                                             "@odata.nextLink": "https://evil.example/steal"}),
        "GET /api/machines/m1/software": lambda q, b: (500, {}),
        "GET /api/machines/m1/vulnerabilities": lambda q, b: (200, {"value": [{"name": "CVE-2026-0001", "severity": "High"}]}),
    })
    dhttp._TOKENS.clear()
    c, cfg = client(tool, "defender"), {"host": "api.security.microsoft.com", "azure_tenant_id": "tenant-1"}
    found = go(sources.defender_find(c, cfg, "ws-12", None))
    assert [d["id"] for d in found] == ["m1"]  # ws-120 starts with the same letters and is not the same host
    sections, _, _ = go(sources.defender_evidence(c, cfg, found[0], SINCE, []))
    by = {s["title"]: s for s in sections}
    assert [r["title"] for r in by["Alerts on the device"]["rows"]] == ["new", "page two"] and found[0]["user"] == "ana"
    assert "evil.example" not in [urlsplit("//" + call[1]).path for call in tool.calls] and len(
        [call for call in tool.calls if call[1].startswith("/api/machines/m1/alerts")]) == 2  # foreign next link not followed
    assert by["Installed software"]["rows"] == [] and "after 3 attempts" in by["Installed software"]["note"]
    assert by["Known vulnerabilities"]["rows"][0]["name"] == "CVE-2026-0001"  # a failed read does not lose the rest

    pages = {None: {"data": [{"threatInfo": {"threatName": "Mimikatz", "createdAt": "2026-11-20T09:10:00Z"}}], "pagination": {"nextCursor": "c2"}},
             "c2": {"data": [{"threatInfo": {"threatName": "Rubeus"}}], "pagination": {"nextCursor": None}}}
    tool = Tool({
        "GET /web/api/v2.1/agents": lambda q, b: (200, {"data": [{"id": "a1", "computerName": "WS-12", "osType": "macos",
                                                                    "isActive": False, "lastActiveDate": "2026-11-19T00:00:00Z"}],
                                                        "pagination": {"nextCursor": None}}),
        "GET /web/api/v2.1/threats": lambda q, b: (200, pages[q.get("cursor", [None])[0]]),
        "GET /web/api/v2.1/agents/applications": lambda q, b: (200, {"data": [{"name": "Zoom", "installedDate": "2026-11-01"}]}),
    })
    c, cfg = client(tool, "sentinelone"), {"host": "usea1-acme.sentinelone.net"}
    device = go(sources.sentinelone_find(c, cfg, "ws-12", None))[0]
    assert (device["os"], device["online"]) == ("macos", False)
    assert tool.calls[0][3]["Authorization"] == "ApiToken value-of-S1_API_TOKEN"
    sections, _, _ = go(sources.sentinelone_evidence(c, cfg, device, SINCE, []))
    assert [r["name"] for r in sections[0]["rows"]] == ["Mimikatz", "Rubeus"] and sections[1]["rows"][0]["name"] == "Zoom"


def test_pull_is_stored_audited_and_guarded(monkeypatch):
    async def body(c, w):
        admin, analyst = hdr(w, "admin"), hdr(w, "analyst")
        base = "/api/v1/device-evidence"
        assert (await c.get(f"{base}/settings", headers=analyst)).status_code == 403
        got = (await c.get(f"{base}/settings", headers=admin)).json()
        assert got["fleet"]["enabled"] is False and got["tools"][0]["secrets"] == [{"name": "FLEET_API_TOKEN", "set": False}]
        async with AsyncSessionLocal() as db:
            asset = CaseAsset(case_id=w.case, tenant_id=w.ta, name="ws-12", asset_type="host")
            db.add(asset)
            await db.commit()
            asset_id = asset.id
        pull_url = f"{base}/cases/{w.case}/assets/{asset_id}/pull"
        assert (await c.post(pull_url, headers=analyst)).status_code == 409  # nothing connected yet
        bad = await c.put(f"{base}/settings", json={"fleet": {"enabled": True, "host": "https://fleet"}}, headers=admin)
        assert bad.status_code == 422
        saved = await c.put(f"{base}/settings", headers=admin, json={
            "fleet": {"enabled": True, "host": "fleet.example.com"}, "never_query": ["dc-*"], "live_queries_per_hour": 3})
        assert saved.status_code == 200 and saved.json()["live_queries_per_hour"] == 3, saved.text

        tool = _fleet()
        real = service.pull

        async def scripted(db, **kw):
            return await real(db, **kw, transport=tool, sleep=tool.sleep)
        monkeypatch.setattr(service, "pull", scripted)

        r = await c.post(pull_url, headers=analyst)  # the secret is not set: reported, not raised
        assert r.status_code == 200 and r.json()[0]["status"] == "error" and "FLEET_API_TOKEN" in r.json()[0]["detail"]
        async with AsyncSessionLocal() as db:
            db.add(TenantSecret(tenant_id=w.ta, name="FLEET_API_TOKEN", value_enc=encrypt("tok"), allowed_hosts=["fleet.example.com"]))
            w.secret_names.append("FLEET_API_TOKEN")
            await db.commit()
        r = await c.post(pull_url, headers=analyst)
        row = r.json()[0]
        assert (row["status"], row["device"]["os"], row["tool_name"]) == ("ok", "linux", "Fleet"), r.text
        assert "live queries not run" in row["detail"]  # the hourly limit of 3 held
        async with AsyncSessionLocal() as db:
            stored = (await db.execute(select(DeviceEvidence).where(DeviceEvidence.case_id == w.case)
                                       .order_by(DeviceEvidence.id.desc()))).scalars().first()
            assert stored.live_queries == 3 and (await db.get(CaseAsset, asset_id)).os == "linux"
            audit = (await db.execute(select(AuditLog.changes).where(
                AuditLog.entity_id == w.case, AuditLog.action == "device_evidence_pulled").order_by(AuditLog.id.desc()))).scalars().first()
            assert audit["tool"] == "fleet" and audit["status"] == "ok" and audit["live_queries"] == 3
        r = await c.post(pull_url, headers=analyst)  # the limit is used up: evidence without live queries
        assert r.json()[0]["status"] == "ok" and not [x for x in tool.calls[-3:] if x[1].endswith("/query")]

        listed = (await c.get(f"{base}/cases/{w.case}", headers=analyst)).json()
        assert listed["connected"] == ["Fleet"] and len(listed["evidence"]) == 1 and listed["evidence"][0]["asset"] == "ws-12"
        # two devices with the same name: reported, nothing queried
        tool.routes["GET /api/v1/fleet/hosts"] = lambda q, b: (200, {"hosts": [
            {"id": 7, "hostname": "ws-12"}, {"id": 8, "hostname": "ws-12.other.example"}] if q["page"][0] == "0" else []})
        r = await c.post(pull_url, headers=analyst)
        assert r.json()[0]["status"] == "ambiguous" and len(r.json()[0]["sections"][0]["rows"]) == 2
        # a host on the never-query list is never asked about
        async with AsyncSessionLocal() as db:
            dc_asset = CaseAsset(case_id=w.case, tenant_id=w.ta, name="DC-01", asset_type="host")
            db.add(dc_asset)
            await db.commit()
            dc_id = dc_asset.id
        before = len(tool.calls)
        r = await c.post(f"{base}/cases/{w.case}/assets/{dc_id}/pull", headers=analyst)
        assert r.json()[0]["status"] == "skipped" and len(tool.calls) == before
        # ... nor reached through its address: the list is enforced on the device the tool resolves
        tool.routes["GET /api/v1/fleet/hosts"] = lambda q, b: (200, {"hosts": [
            {"id": 7, "hostname": "dc-01.corp.example", "primary_ip": "10.9.9.9", "status": "online", "platform": "windows"}]
            if q["page"][0] == "0" else []})
        async with AsyncSessionLocal() as db:
            by_ip = CaseAsset(case_id=w.case, tenant_id=w.ta, name="10.9.9.9", asset_type="ip")
            db.add(by_ip)
            await db.commit()
            ip_id = by_ip.id
        r = await c.post(f"{base}/cases/{w.case}/assets/{ip_id}/pull", headers=analyst)
        got = r.json()[0]
        assert got["status"] == "skipped" and got["device"] is None and got["sections"] == [], r.text
        assert tool.calls[-1][1] == "/api/v1/fleet/hosts"  # only the lookup ran; the device itself was never read
        # another organization cannot read or pull
        assert (await c.get(f"{base}/cases/{w.case}", headers=hdr(w, "admin_b"))).status_code == 404
        assert (await c.post(pull_url, headers=hdr(w, "admin_b"))).status_code == 404
        async with AsyncSessionLocal() as db:  # rows the shared cleanup does not know about
            from sqlalchemy import delete
            await db.execute(delete(DeviceEvidence).where(DeviceEvidence.case_id == w.case))
            await db.execute(delete(CaseAsset).where(CaseAsset.case_id == w.case))
            (await db.get(Tenant, w.ta)).device_sources = None
            await db.commit()
    run(body)
