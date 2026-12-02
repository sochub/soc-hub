"""The organization's device evidence settings (tenants.device_sources) and the per-OS query sets.

Which secrets each tool reads (the same names the alert-pull and containment workflows use, so one connection
serves both) and the read-only scopes it needs are stated here and shown on the settings page.
"""
import fnmatch
import re
from typing import Any, Dict, List, Optional

OSES = ("windows", "macos", "linux")
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

TOOLS: Dict[str, dict] = {
    "fleet": {
        "name": "Fleet", "host_help": "Your Fleet server, host only (fleet.example.com).", "default_host": "",
        "secrets": ["FLEET_API_TOKEN"],
        "scopes": "An API-only user with the Observer role (it can read hosts and run the saved read-only queries; "
                  "it cannot change anything). Bind the secret to your Fleet host.",
    },
    "crowdstrike": {
        "name": "CrowdStrike Falcon", "host_help": "Your Falcon cloud's API host.", "default_host": "api.crowdstrike.com",
        "secrets": ["FALCON_CLIENT_ID", "FALCON_CLIENT_SECRET"],
        "scopes": "API client scopes: Hosts (Read) and Alerts (Read). No write scope, no Real Time Response.",
    },
    "defender": {
        "name": "Microsoft Defender for Endpoint", "host_help": "The Defender API host.",
        "default_host": "api.security.microsoft.com",
        "secrets": ["DEFENDER_CLIENT_ID", "DEFENDER_CLIENT_SECRET"],
        "scopes": "Application permissions on WindowsDefenderATP: Machine.Read.All, Alert.Read.All, User.Read.All, "
                  "Software.Read.All, Vulnerability.Read.All. Bind both secrets to login.microsoftonline.com and "
                  "the API host. Needs the Entra tenant ID below.",
    },
    "sentinelone": {
        "name": "SentinelOne", "host_help": "Your management console host (usea1-acme.sentinelone.net).",
        "default_host": "", "secrets": ["S1_API_TOKEN"],
        "scopes": "A service user with a Viewer role (Endpoints: view, Threats: view). Bind the secret to the console host.",
    },
}
DEFAULT_CAP = 60          # live queries per organization per hour (they run on production devices)
MAX_CAP = 600

BUILTIN_QUERIES = """\
## Running processes and their parents | windows, macos, linux
SELECT p.pid, p.name, p.path, p.cmdline, p.parent, pp.name AS parent_name, u.username, p.start_time FROM processes p LEFT JOIN processes pp ON p.parent = pp.pid LEFT JOIN users u ON p.uid = u.uid ORDER BY p.start_time DESC LIMIT 100

## Network connections | windows, macos, linux
SELECT s.pid, p.name, s.local_address, s.local_port, s.remote_address, s.remote_port, s.protocol FROM process_open_sockets s LEFT JOIN processes p USING (pid) WHERE s.remote_port != 0 LIMIT 100

## Listening ports | windows, macos, linux
SELECT l.port, l.protocol, l.address, p.name, p.path FROM listening_ports l LEFT JOIN processes p USING (pid) WHERE l.port != 0 LIMIT 100

## Logged-in users | windows, macos, linux
SELECT type, user, host, time, pid FROM logged_in_users LIMIT 50

## Recent sign-ins | macos, linux
SELECT username, tty, host, type, time FROM last ORDER BY time DESC LIMIT 50

## Services | windows
SELECT name, display_name, status, start_type, path, user_account FROM services WHERE start_type IN ('AUTO_START', 'DEMAND_START') LIMIT 200

## Scheduled tasks | windows
SELECT name, action, path, enabled, state, last_run_time, next_run_time FROM scheduled_tasks WHERE enabled = 1 LIMIT 200

## Run keys | windows
SELECT key, name, data, mtime FROM registry WHERE key LIKE 'HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run%' OR key LIKE 'HKEY_USERS\\%\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run%' LIMIT 100

## Startup items | windows, macos
SELECT name, path, args, type, source, status, username FROM startup_items LIMIT 100

## Launch agents and daemons | macos
SELECT label, name, path, program, program_arguments, run_at_load, username FROM launchd WHERE run_at_load = '1' LIMIT 200

## Systemd units | linux
SELECT id, description, load_state, active_state, sub_state, fragment_path, user FROM systemd_units WHERE active_state = 'active' AND id LIKE '%.service' LIMIT 200

## Cron jobs | linux, macos
SELECT command, path, minute, hour, day_of_month, month, day_of_week FROM crontab LIMIT 100

## Recently installed software | windows
SELECT name, version, publisher, install_date, install_location FROM programs ORDER BY install_date DESC LIMIT 50

## Recently used applications | macos
SELECT name, bundle_identifier, bundle_short_version, path, last_opened_time FROM apps ORDER BY last_opened_time DESC LIMIT 50

## Installed packages (deb) | linux
SELECT name, version, source, maintainer FROM deb_packages LIMIT 200

## Installed packages (rpm) | linux
SELECT name, version, release, vendor, install_time FROM rpm_packages ORDER BY install_time DESC LIMIT 200

## PowerShell script blocks | windows
SELECT time, script_block_id, script_path, script_text FROM powershell_events ORDER BY time DESC LIMIT 30

## Local administrators | windows
SELECT u.username, u.description, u.type FROM user_groups ug JOIN users u USING (uid) JOIN groups g USING (gid) WHERE g.groupname = 'Administrators' LIMIT 50

## Gatekeeper | macos
SELECT assessments_enabled, dev_id_enabled, version FROM gatekeeper

## Configuration profiles | macos
SELECT domain, name, value, username FROM managed_policies LIMIT 100

## Sudoers | linux
SELECT source, header, rule_details FROM sudoers LIMIT 100

## Authorized SSH keys | linux, macos
SELECT u.username, k.key_file, k.algorithm, k.comment FROM users u CROSS JOIN authorized_keys k USING (uid) LIMIT 100

## Kernel modules | linux
SELECT name, size, used_by, status FROM kernel_modules LIMIT 200
"""


def parse_queries(text: str) -> List[dict]:
    """[{name, platforms, sql}] from the plain-text form. Each query is one read-only SELECT for the listed
    operating systems only. Raises ValueError with a readable reason."""
    if len(text or "") > 20_000:
        raise ValueError("at most 20000 characters")
    out: List[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("##"):
            name, _, oses = line.lstrip("#").partition("|")
            platforms = [p.strip().lower() for p in oses.split(",") if p.strip()]
            if not name.strip() or not platforms or any(p not in OSES for p in platforms):
                raise ValueError(f"write a query header as: ## Name | {', '.join(OSES)} (got {line[:60]!r})")
            out.append({"name": name.strip()[:80], "platforms": platforms, "sql": ""})
        elif not out:
            raise ValueError("start each query with a line like: ## Running processes | windows, linux")
        else:
            out[-1]["sql"] = (out[-1]["sql"] + " " + line).strip()
    if not out or len(out) > 60:
        raise ValueError("1 to 60 queries")
    for q in out:
        sql = q["sql"].rstrip(";").strip()
        # One statement, and a SELECT: osquery tables are read-only, this keeps it to one plain read.
        if not re.match(r"(?is)^select\s", sql) or ";" in sql or len(sql) > 2000:
            raise ValueError(f"{q['name']}: one SELECT statement of at most 2000 characters")
        q["sql"] = sql
    return out


def queries_for(cfg: dict, os_name: str) -> List[dict]:
    """The queries that may run on a device of this operating system; a query marked for another never does."""
    try:
        every = parse_queries(cfg.get("queries") or BUILTIN_QUERIES)
    except ValueError:
        every = parse_queries(BUILTIN_QUERIES)
    return [q for q in every if os_name in q["platforms"]]


def normalise(raw: Optional[dict]) -> Dict[str, Any]:
    """Stored settings with every key present (missing ones at their default)."""
    raw = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {}
    for key, tool in TOOLS.items():
        t = raw.get(key) if isinstance(raw.get(key), dict) else {}
        out[key] = {"enabled": bool(t.get("enabled")), "host": str(t.get("host") or tool["default_host"])}
    out["defender"]["azure_tenant_id"] = str((raw.get("defender") or {}).get("azure_tenant_id") or "") \
        if isinstance(raw.get("defender"), dict) else ""
    out["never_query"] = [str(p) for p in raw.get("never_query") or [] if isinstance(p, str)][:200]
    cap = raw.get("live_queries_per_hour")
    out["live_queries_per_hour"] = cap if isinstance(cap, int) and 0 <= cap <= MAX_CAP else DEFAULT_CAP
    out["queries"] = raw.get("queries") if isinstance(raw.get("queries"), str) and raw.get("queries").strip() else None
    return out


def validate(body: dict) -> Dict[str, Any]:
    """Settings as an admin saved them, checked. Raises ValueError with a readable reason."""
    cfg = normalise(body)
    for key, tool in TOOLS.items():
        host = cfg[key]["host"] = cfg[key]["host"].strip().lower().rstrip(".")
        if cfg[key]["enabled"] and not _HOST.match(host):
            raise ValueError(f"{tool['name']}: enter the host name only, without https:// or a path")
    if cfg["defender"]["enabled"] and not _UUID.match(cfg["defender"]["azure_tenant_id"].strip().lower()):
        raise ValueError("Microsoft Defender for Endpoint: the Entra tenant ID is a GUID")
    cfg["defender"]["azure_tenant_id"] = cfg["defender"]["azure_tenant_id"].strip().lower()
    cfg["never_query"] = [p.strip().lower() for p in cfg["never_query"] if p.strip()]
    if any(len(p) > 253 for p in cfg["never_query"]):
        raise ValueError("a never-query entry is a host name or a pattern like fin-*")
    if cfg["queries"]:
        parse_queries(cfg["queries"])
    return cfg


def never_query(cfg: dict, hostname: str) -> bool:
    name = (hostname or "").lower()
    return any(fnmatch.fnmatchcase(name, p) or fnmatch.fnmatchcase(name.split(".")[0], p) for p in cfg["never_query"])


def os_family(value: Any) -> str:
    """windows | macos | linux | other, from whatever a tool calls the platform."""
    v = str(value or "").lower()
    if "mac" in v or "darwin" in v or "os x" in v:  # before windows: "darwin" contains "win"
        return "macos"
    if v.startswith("win") or "windows" in v:
        return "windows"
    if any(k in v for k in ("linux", "ubuntu", "debian", "rhel", "centos", "amzn", "fedora", "suse", "arch", "rocky", "alma", "oracle")):
        return "linux"
    return "other"
