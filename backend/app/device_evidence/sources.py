"""The four endpoint tools. Each has the same two calls:

    find(client, cfg, hostname, ip) -> [device]        (step 1: identify; more than one = ambiguous)
    evidence(client, cfg, device, since, queries) -> (sections, query names, live queries run)

Read-only calls only: no remote shell, no live response session, no containment. Lists are read page by page up
to MAX_PAGES and ROWS; a section that had more says so (`truncated`). One failing read does not lose the others:
it becomes a section that says what could not be read.

# NOT VERIFIED AGAINST LIVE TENANTS: the requests follow each vendor's published API (paths, filters, paging) and
# are tested against responses written from that documentation. Field names that differ in a real tenant show up
# as empty cells, not as errors. See docs/copilot/device-evidence.md.
"""
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from app.device_evidence.config import os_family
from app.device_evidence.http import Client, ToolError

MAX_PAGES = 5
ROWS = 50
CELL = 300
LIVE_QUERY_TIMEOUT = 30.0  # Fleet answers a live query when the host does, or after its own 25 s period

Section = Dict[str, Any]


def _cell(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float)):
        return v
    if isinstance(v, (list, tuple)):
        v = ", ".join(str(x) for x in v[:10])
    return str(v)[:CELL]


def _rows(items: List[dict], keys: Optional[List[str]] = None) -> List[dict]:
    out = []
    for item in items[:ROWS]:
        if isinstance(item, dict):
            out.append({k: _cell(item.get(k)) for k in (keys or list(item)[:12])})
    return out


def _section(title: str, items: List[dict], keys: Optional[List[str]] = None, more: bool = False) -> Section:
    return {"title": title, "rows": _rows(items, keys), "truncated": more or len(items) > ROWS}


async def _try(sections: List[Section], title: str, read: Callable) -> None:
    """Run one read; a failure is recorded as a section instead of ending the pull. Auth and deadline errors do
    end it: nothing after them would work either."""
    try:
        sections.append(await read())
    except ToolError as e:
        if e.kind in ("auth", "deadline", "config"):
            raise
        sections.append({"title": title, "rows": [], "truncated": False, "note": str(e)})


def _same_host(candidate: Any, wanted: str) -> bool:
    a, b = str(candidate or "").lower().rstrip("."), wanted.lower().rstrip(".")
    return bool(a) and (a == b or a.split(".")[0] == b.split(".")[0])


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- Fleet

async def _fleet_headers(client: Client, cfg: dict) -> dict:
    return {"Authorization": f"Bearer {await client.secret('FLEET_API_TOKEN', cfg['host'])}", "Accept": "application/json"}


def _fleet_device(h: dict) -> dict:
    return {"id": h.get("id"), "hostname": h.get("hostname") or h.get("computer_name"),
            "os": os_family(h.get("platform")), "os_version": h.get("os_version"), "last_seen": h.get("seen_time"),
            "user": None, "ip": h.get("primary_ip"), "serial": h.get("hardware_serial"),
            "online": h.get("status") == "online", "healthy": h.get("status") in ("online", "offline")}


async def fleet_find(client: Client, cfg: dict, hostname: str, ip: Optional[str]) -> List[dict]:
    base, headers = f"https://{cfg['host']}/api/v1/fleet/hosts", await _fleet_headers(client, cfg)
    for term, match in ((hostname, lambda h: _same_host(h.get("hostname"), hostname) or _same_host(h.get("computer_name"), hostname)),
                        (ip, lambda h: h.get("primary_ip") == ip or h.get("public_ip") == ip)):
        if not term:
            continue
        found: List[dict] = []
        for page in range(MAX_PAGES):  # zero-based pages; a short page is the last one
            data = await client.request("GET", base, what="hosts", headers=headers,
                                        params={"query": term, "per_page": ROWS, "page": page})
            hosts = (data or {}).get("hosts") or []
            found += [h for h in hosts if isinstance(h, dict) and match(h)]
            if len(hosts) < ROWS:
                break
        if found:
            return [_fleet_device(h) for h in found]
    return []


async def fleet_evidence(client: Client, cfg: dict, device: dict, since: datetime, queries: List[dict]
                         ) -> Tuple[List[Section], List[str], int]:
    base, headers = f"https://{cfg['host']}/api/v1/fleet/hosts/{device['id']}", await _fleet_headers(client, cfg)
    sections: List[Section] = []
    names: List[str] = []

    async def detail():
        host = ((await client.request("GET", base, what="the host record", headers=headers)) or {}).get("host") or {}
        device["user"] = next((u.get("username") for u in host.get("users") or [] if u.get("type") == "person"), None) \
            if isinstance(host.get("users"), list) else None
        failing = [p for p in host.get("policies") or [] if isinstance(p, dict) and p.get("response") == "fail"]
        return _section("Policies failing", failing, ["name", "description", "resolution"])

    async def software():
        vulnerable, more = [], False
        for page in range(MAX_PAGES):
            data = await client.request("GET", f"{base}/software", what="the software inventory", headers=headers,
                                        params={"per_page": 100, "page": page, "vulnerable": "true"})
            for s in (data or {}).get("software") or []:
                cves = [v.get("cve") for v in s.get("vulnerabilities") or [] if isinstance(v, dict)]
                versions = [v.get("version") for v in s.get("installed_versions") or [] if isinstance(v, dict)]
                vulnerable.append({"name": s.get("name"), "version": s.get("version") or versions, "source": s.get("source"), "cves": cves})
            more = bool(((data or {}).get("meta") or {}).get("has_next_results"))
            if not more:
                break
        return _section("Software with known vulnerabilities", vulnerable, more=more)

    names += ["host record and failing policies", "vulnerable software"]
    await _try(sections, "Policies failing", detail)
    await _try(sections, "Software with known vulnerabilities", software)
    live = 0
    if device.get("online"):
        for q in queries:
            async def run(q=q):
                data = await client.request("POST", f"{base}/query", what=f"live query “{q['name']}”", headers=headers,
                                            body={"query": q["sql"]}, timeout=LIVE_QUERY_TIMEOUT)
                if (data or {}).get("error"):  # osquery's own message: a missing table on this OS version, mostly
                    return {"title": q["name"], "rows": [], "truncated": False,
                            "note": "the device could not run this query (the table may not exist on it)"}
                if (data or {}).get("status") == "offline":
                    return {"title": q["name"], "rows": [], "truncated": False, "note": "the device did not answer in time"}
                return _section(q["name"], (data or {}).get("rows") or [])
            names.append(q["name"])
            live += 1
            await _try(sections, q["name"], run)
    return sections, names, live


# ---------------------------------------------------------------- CrowdStrike Falcon

async def _falcon_headers(client: Client, cfg: dict) -> dict:
    host = cfg["host"]
    token = await client.oauth_token(f"https://{host}/oauth2/token", await client.secret("FALCON_CLIENT_ID", host),
                                     await client.secret("FALCON_CLIENT_SECRET", host))
    return {"Authorization": f"Bearer {token}", "Accept": "application/json", "Content-Type": "application/json"}


def _fql(value: str) -> str:
    return value.replace("\\", "").replace("'", "")  # FQL string literal: quotes cannot be escaped, so they go


async def _falcon_ids(client: Client, url: str, headers: dict, fql: str, what: str, sort: Optional[str] = None) -> Tuple[List[str], bool]:
    """Every id a Falcon query endpoint returns, by offset, up to MAX_PAGES."""
    ids: List[str] = []
    total = 0
    for _ in range(MAX_PAGES):
        data = await client.request("GET", url, what=what, headers=headers,
                                    params={"filter": fql, "limit": 100, "offset": len(ids), "sort": sort})
        page = [i for i in (data or {}).get("resources") or [] if isinstance(i, str)]
        ids += page
        total = (((data or {}).get("meta") or {}).get("pagination") or {}).get("total") or len(ids)
        if not page or len(ids) >= total:
            break
    return ids, total > len(ids)


def _falcon_device(d: dict) -> dict:
    return {"id": d.get("device_id"), "hostname": d.get("hostname"), "os": os_family(d.get("platform_name")),
            "os_version": d.get("os_version"), "last_seen": d.get("last_seen"), "user": d.get("last_login_user"),
            "ip": d.get("local_ip"), "serial": d.get("serial_number"), "online": None,
            "healthy": d.get("status") in ("normal", "contained", "containment_pending", "lift_containment_pending"),
            "containment": d.get("status")}


async def crowdstrike_find(client: Client, cfg: dict, hostname: str, ip: Optional[str]) -> List[dict]:
    base, headers = f"https://{cfg['host']}", await _falcon_headers(client, cfg)
    for fql in filter(None, [f"hostname:'{_fql(hostname)}'" if hostname else "", f"local_ip:'{_fql(ip)}'" if ip else ""]):
        ids, _ = await _falcon_ids(client, f"{base}/devices/queries/devices/v1", headers, fql, "devices")
        if ids:
            data = await client.request("POST", f"{base}/devices/entities/devices/v2", what="device records",
                                        headers=headers, body={"ids": ids[:ROWS]})
            return [_falcon_device(d) for d in (data or {}).get("resources") or [] if isinstance(d, dict)]
    return []


async def crowdstrike_evidence(client: Client, cfg: dict, device: dict, since: datetime, queries: List[dict]
                               ) -> Tuple[List[Section], List[str], int]:
    base, headers = f"https://{cfg['host']}", await _falcon_headers(client, cfg)
    sections: List[Section] = []

    async def alerts():
        fql = f"device.device_id:'{_fql(str(device['id']))}'+created_timestamp:>='{_iso(since)}'"
        ids, more = await _falcon_ids(client, f"{base}/alerts/queries/alerts/v2", headers, fql, "alerts on the device",
                                      sort="created_timestamp.desc")
        if not ids:
            return _section("Detections on the device", [])
        data = await client.request("POST", f"{base}/alerts/entities/alerts/v2", what="alert details", headers=headers,
                                    body={"composite_ids": ids[:ROWS]})
        items = []
        for a in (data or {}).get("resources") or []:
            parent = a.get("parent_details") if isinstance(a.get("parent_details"), dict) else {}
            items.append({"time": a.get("created_timestamp") or a.get("timestamp"), "name": a.get("display_name") or a.get("name"),
                          "severity": a.get("severity_name") or a.get("severity"), "tactic": a.get("tactic"),
                          "technique": a.get("technique"), "status": a.get("status"), "file": a.get("filename"),
                          "command_line": a.get("cmdline"), "parent": parent.get("filename"),
                          "parent_command_line": parent.get("cmdline"), "user": a.get("user_name"),
                          "network": [f"{n.get('remote_address')}:{n.get('remote_port')}" for n in a.get("network_accesses") or []
                                      if isinstance(n, dict)]})
        return _section("Detections on the device", items, more=more or len(ids) > ROWS)

    await _try(sections, "Detections on the device", alerts)
    return sections, ["detections in the time window, with their process and network details"], 0


# ---------------------------------------------------------------- Microsoft Defender for Endpoint

async def _defender_headers(client: Client, cfg: dict) -> dict:
    login = "login.microsoftonline.com"
    token = await client.oauth_token(
        f"https://{login}/{cfg['azure_tenant_id']}/oauth2/v2.0/token", await client.secret("DEFENDER_CLIENT_ID", login),
        await client.secret("DEFENDER_CLIENT_SECRET", login), scope="https://api.securitycenter.microsoft.com/.default")
    # The token is used at the API host: both secrets must be bound to it as well (as the workflows require).
    await client.secret("DEFENDER_CLIENT_SECRET", cfg["host"])
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


async def _odata(client: Client, url: str, headers: dict, what: str, params: Optional[dict] = None) -> Tuple[List[dict], bool]:
    """Every row of an OData list, following @odata.nextLink up to MAX_PAGES. A next link is only followed on
    the host the first request went to."""
    from urllib.parse import urlsplit
    rows: List[dict] = []
    host = urlsplit(url).hostname
    for _ in range(MAX_PAGES):
        data = await client.request("GET", url, what=what, headers=headers, params=params)
        rows += [r for r in (data or {}).get("value") or [] if isinstance(r, dict)]
        url, params = (data or {}).get("@odata.nextLink"), None
        if not isinstance(url, str) or urlsplit(url).hostname != host:
            return rows, False
    return rows, True


def _defender_device(m: dict) -> dict:
    return {"id": m.get("id"), "hostname": m.get("computerDnsName"), "os": os_family(m.get("osPlatform")),
            "os_version": m.get("version") or m.get("osVersion"), "last_seen": m.get("lastSeen"), "user": None,
            "ip": m.get("lastIpAddress"), "serial": None, "online": None,
            "healthy": m.get("healthStatus") == "Active", "health": m.get("healthStatus"),
            "risk": m.get("riskScore"), "exposure": m.get("exposureLevel")}


async def defender_find(client: Client, cfg: dict, hostname: str, ip: Optional[str]) -> List[dict]:
    base, headers = f"https://{cfg['host']}/api/machines", await _defender_headers(client, cfg)
    if hostname:
        name = hostname.lower().replace("'", "''")  # OData string literal: a quote is doubled
        rows, _ = await _odata(client, base, headers, "machines",
                               {"$filter": f"startswith(computerDnsName,'{name.split('.')[0]}')", "$top": ROWS})
        rows = [m for m in rows if _same_host(m.get("computerDnsName"), hostname)]
        if rows:
            return [_defender_device(m) for m in rows]
    if ip:
        rows, _ = await _odata(client, base, headers, "machines", {"$filter": f"lastIpAddress eq '{ip.replace(chr(39), '')}'", "$top": ROWS})
        return [_defender_device(m) for m in rows]
    return []


async def defender_evidence(client: Client, cfg: dict, device: dict, since: datetime, queries: List[dict]
                            ) -> Tuple[List[Section], List[str], int]:
    base, headers = f"https://{cfg['host']}/api/machines/{device['id']}", await _defender_headers(client, cfg)
    sections: List[Section] = []

    async def users():
        rows, more = await _odata(client, f"{base}/logonusers", headers, "logged-on users")
        if rows:
            device["user"] = rows[0].get("accountName")
        return _section("Logged-on users", rows, ["accountName", "accountDomain", "lastSeen", "logonTypes", "isDomainAdmin"], more)

    async def alerts():
        rows, more = await _odata(client, f"{base}/alerts", headers, "alerts on the device")
        recent = [a for a in rows if str(a.get("alertCreationTime") or "") >= _iso(since)[:19]]
        return _section("Alerts on the device", recent, ["alertCreationTime", "title", "severity", "category", "status",
                                                         "detectionSource", "mitreTechniques", "threatName"], more)

    async def software():
        rows, more = await _odata(client, f"{base}/software", headers, "installed software")
        return _section("Installed software", rows, ["name", "vendor", "weaknesses", "publicExploit", "activeAlert"], more)

    async def vulnerabilities():
        rows, more = await _odata(client, f"{base}/vulnerabilities", headers, "known vulnerabilities")
        return _section("Known vulnerabilities", rows, ["name", "severity", "cvssV3", "publicExploit", "exploitInKit"], more)

    for title, read in (("Logged-on users", users), ("Alerts on the device", alerts), ("Installed software", software),
                        ("Known vulnerabilities", vulnerabilities)):
        await _try(sections, title, read)
    return sections, ["logged-on users", "alerts in the time window", "installed software", "known vulnerabilities"], 0


# ---------------------------------------------------------------- SentinelOne

async def _s1_headers(client: Client, cfg: dict) -> dict:
    return {"Authorization": f"ApiToken {await client.secret('S1_API_TOKEN', cfg['host'])}", "Accept": "application/json"}


async def _s1_list(client: Client, url: str, headers: dict, what: str, params: dict) -> Tuple[List[dict], bool]:
    """Every row of a SentinelOne list, by cursor, up to MAX_PAGES."""
    rows: List[dict] = []
    cursor = None
    for _ in range(MAX_PAGES):
        data = await client.request("GET", url, what=what, headers=headers, params={**params, "limit": 100, "cursor": cursor})
        rows += [r for r in (data or {}).get("data") or [] if isinstance(r, dict)]
        cursor = ((data or {}).get("pagination") or {}).get("nextCursor")
        if not cursor:
            return rows, False
    return rows, True


def _s1_device(a: dict) -> dict:
    return {"id": a.get("id"), "hostname": a.get("computerName"), "os": os_family(a.get("osType")),
            "os_version": " ".join(filter(None, [a.get("osName"), a.get("osRevision")])) or None,
            "last_seen": a.get("lastActiveDate"), "user": a.get("lastLoggedInUserName"),
            "ip": a.get("lastIpToMgmt") or a.get("externalIp"), "serial": a.get("serialNumber"),
            "online": a.get("isActive"), "healthy": bool(a.get("isActive")) and not a.get("isDecommissioned"),
            "network_status": a.get("networkStatus"), "active_threats": a.get("activeThreats"), "infected": a.get("infected")}


async def sentinelone_find(client: Client, cfg: dict, hostname: str, ip: Optional[str]) -> List[dict]:
    url, headers = f"https://{cfg['host']}/web/api/v2.1/agents", await _s1_headers(client, cfg)
    if hostname:
        rows, _ = await _s1_list(client, url, headers, "agents", {"computerName__like": hostname.split(".")[0]})
        rows = [a for a in rows if _same_host(a.get("computerName"), hostname)]
        if rows:
            return [_s1_device(a) for a in rows]
    if ip:
        rows, _ = await _s1_list(client, url, headers, "agents", {"networkInterfaceInet__contains": ip})
        return [_s1_device(a) for a in rows]
    return []


async def sentinelone_evidence(client: Client, cfg: dict, device: dict, since: datetime, queries: List[dict]
                               ) -> Tuple[List[Section], List[str], int]:
    base, headers = f"https://{cfg['host']}/web/api/v2.1", await _s1_headers(client, cfg)
    sections: List[Section] = []

    async def threats():
        rows, more = await _s1_list(client, f"{base}/threats", headers, "threats on the device",
                                    {"agentIds": device["id"], "createdAt__gte": _iso(since), "sortBy": "createdAt", "sortOrder": "desc"})
        items = []
        for t in rows:
            info = t.get("threatInfo") if isinstance(t.get("threatInfo"), dict) else {}
            items.append({"time": info.get("createdAt"), "name": info.get("threatName"), "classification": info.get("classification"),
                          "confidence": info.get("confidenceLevel"), "verdict": info.get("analystVerdict"),
                          "mitigation": info.get("mitigationStatus"), "file": info.get("filePath"), "sha1": info.get("sha1"),
                          "process": info.get("originatorProcess"), "user": info.get("processUser"),
                          "indicators": [i.get("description") for i in t.get("indicators") or [] if isinstance(i, dict)]})
        return _section("Threats on the device", items, more=more)

    async def applications():
        data = await client.request("GET", f"{base}/agents/applications", what="installed applications", headers=headers,
                                    params={"ids": device["id"]})
        apps = sorted([a for a in (data or {}).get("data") or [] if isinstance(a, dict)],
                      key=lambda a: str(a.get("installedDate") or ""), reverse=True)
        return _section("Recently installed applications", apps, ["name", "version", "publisher", "installedDate"])

    await _try(sections, "Threats on the device", threats)
    await _try(sections, "Recently installed applications", applications)
    return sections, ["threats in the time window", "installed applications"], 0


SOURCES: Dict[str, Tuple[Callable, Callable]] = {
    "fleet": (fleet_find, fleet_evidence),
    "crowdstrike": (crowdstrike_find, crowdstrike_evidence),
    "defender": (defender_find, defender_evidence),
    "sentinelone": (sentinelone_find, sentinelone_evidence),
}
