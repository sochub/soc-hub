"""Copilot tools: what the copilot can use to answer from a system outside the product (a SIEM search, a SQL
statement), e.g. "what are the last 10 days of sign-ins for ana?".

The tools are written here, one function each. An organization connects a system in Settings > Copilot
(host and a read-only credential); the tools of every connected system are what the copilot discovers: they are
listed in its context, and for a message that asks for their data the model picks one and fills its inputs.

Inputs are the trust boundary (the model writes them, and case text it read may have been planted):
  text    a name or value: letters, digits and . _ @ : + - / and spaces only, so it cannot break out of the
          quotes a tool puts it in
  number  a whole number within min..max
  query   free text in the outside system's own language. Never run without the analyst: a tool with a query
          input is proposed as a card and runs on Confirm.
"""
import asyncio
import base64
import re
import ssl
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlencode

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit_log import AuditLog
from app.models.tenant import Tenant
from app.utils.audit import create_audit_log
from app.utils.crypto import decrypt, encrypt
from app.workflows.errors import NodeError, RetryableNodeError
from app.workflows.nodes import http as wfhttp
from app.workflows.ssrf import SSRFError

PER_HOUR = 60          # ponytail: one fixed cap per organization; make it a setting if a team hits it
ROWS, COLUMNS, CELL = 200, 20, 300
MODEL_ROWS, MODEL_CHARS, TABLE_ROWS, TABLE_COLUMNS = 40, 6000, 15, 8
_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_ID = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_TEXT = re.compile(r"^[\w.@:+\-/ ]{1,200}$")


def _trust(pem: str) -> ssl.SSLContext:
    """A context that trusts the public authorities plus the admin's own root. The chain and the host name are
    still verified. Strict RFC 5280 checking (Python 3.13's default) is off for it: the root that Wazuh's own
    certificate tool generates has no key usage extension, and strict mode rejects every such install."""
    ctx = ssl.create_default_context(cadata=pem)
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


class ToolError(Exception):
    """A tool could not answer; the message is for the analyst (never a credential or a full URL)."""


# ── the systems an organization can connect ──────────────────────────────────────────────────────────────────
# fields: (key, label, kind, default, help). kind: host | id | port | text | pem. secrets are write-only.
SYSTEMS: Dict[str, Dict[str, Any]] = {
    "splunk": {
        "label": "Splunk",
        "help": "Create an authentication token (Settings > Tokens) for a user whose role can only search the indexes the "
                "SOC may read, with no delete or output capabilities: that role is what keeps a search read-only.",
        "fields": [("host", "Management host", "host", "", "The search head's management API host, without https:// or the port. Splunk Cloud: <stack>.splunkcloud.com"),
                   ("port", "Management port", "port", 8089, ""),
                   ("signin_search", "Sign-in events search", "text", "tag=authentication", "What selects sign-in events for the sign-ins tool. The default uses the Common Information Model tag")],
        "secrets": [("token", "Authentication token")],
    },
    "crowdstrike": {
        "label": "CrowdStrike Next-Gen SIEM",
        "help": "An API client (Support and resources > API clients and keys) with the NGSIEM scope only, Read and Write "
                "(starting a search counts as a write there). A client of its own cannot contain hosts or change anything else.",
        "fields": [("host", "Falcon API host", "host", "", "api.crowdstrike.com (US-1), api.us-2.crowdstrike.com, api.eu-1.crowdstrike.com or api.laggar.gcw.crowdstrike.com"),
                   ("repository", "Repository or view", "id", "search-all", "search-all covers Falcon and third-party data")],
        "secrets": [("client_id", "API client ID"), ("client_secret", "API client secret")],
    },
    "wazuh": {
        "label": "Wazuh",
        "help": "The Wazuh indexer (where alerts are stored), not the manager API. Create an indexer user with a read-only "
                "role on wazuh-alerts-* (Indexer management > Security). If the indexer uses your own certificate authority, "
                "paste its root certificate: the connection is always verified.",
        "fields": [("host", "Indexer host", "host", "", "The indexer's host name as its certificate names it, without https:// or the port"),
                   ("port", "Indexer port", "port", 9200, ""),
                   ("username", "Indexer user", "id", "", "A user that can only read wazuh-alerts-*"),
                   ("ca_cert", "Root CA certificate (PEM, optional)", "pem", "", "Only when the indexer's certificate is not from a public authority: the contents of root-ca.pem")],
        "secrets": [("password", "Password")],
    },
    "databricks": {
        "label": "Databricks",
        "help": "A service principal with SELECT only on the schemas the SOC may read and CAN USE on one SQL warehouse. The "
                "statement is written by the model and corrected by the analyst, so those grants are what keeps it read-only.",
        "fields": [("host", "Workspace host", "host", "", "For example dbc-a1b2c3d4-e5f6.cloud.databricks.com, without https://"),
                   ("warehouse_id", "SQL warehouse ID", "id", "", "SQL Warehouses > the warehouse > Connection details: the last part of the HTTP path"),
                   ("tables", "Tables the copilot may ask about", "text", "", "The model writes better SQL when it knows the names, e.g. sec.auth_events(ts, user, src_ip, result, app)")],
        "secrets": [("token", "Access token")],
    },
}


def normalise(raw: Any) -> Dict[str, dict]:
    raw = raw if isinstance(raw, dict) else {}
    out = {}
    for key, system in SYSTEMS.items():
        saved = raw.get(key) if isinstance(raw.get(key), dict) else {}
        out[key] = {"enabled": bool(saved.get("enabled")),
                    **{f[0]: saved.get(f[0], f[3]) for f in system["fields"]},
                    **{f"{s[0]}_enc": saved.get(f"{s[0]}_enc") for s in system["secrets"]}}
    return out


def validate(body: Any, saved: Dict[str, dict]) -> Dict[str, dict]:
    """The settings to store. A secret left empty keeps the stored one. ValueError names what is wrong."""
    body = body if isinstance(body, dict) else {}
    out = {}
    for key, system in SYSTEMS.items():
        given = body.get(key) if isinstance(body.get(key), dict) else {}
        cfg: Dict[str, Any] = {"enabled": bool(given.get("enabled"))}
        for name, label, kind, default, _help in system["fields"]:
            value = given.get(name, saved[key][name])
            value = str(value if value is not None else "").strip()
            if kind == "port":
                if not value.isdigit() or not 1 <= int(value) <= 65535:
                    raise ValueError(f"{system['label']}: {label} must be a port number")
                cfg[name] = int(value)
                continue
            if kind == "host" and value and not _HOST.fullmatch(value):
                raise ValueError(f"{system['label']}: {label} is a host name only (no https://, no path)")
            if kind == "id" and value and not _ID.fullmatch(value):
                raise ValueError(f"{system['label']}: {label} may hold letters, digits and . _ - only")
            if kind == "pem":
                if value and ("-----BEGIN CERTIFICATE-----" not in value or len(value) > 20_000):
                    raise ValueError(f"{system['label']}: {label} must be a PEM certificate")
                if value:
                    try:
                        _trust(value)
                    except ssl.SSLError:
                        raise ValueError(f"{system['label']}: {label} could not be read as a certificate")
            elif len(value) > 2000:
                raise ValueError(f"{system['label']}: {label} is too long")
            cfg[name] = value or (default if kind == "id" else value)
        for name, label in system["secrets"]:
            new = str(given.get(name) or "").strip()
            if len(new) > 8000:
                raise ValueError(f"{system['label']}: {label} is too long")
            cfg[f"{name}_enc"] = encrypt(new) if new else saved[key][f"{name}_enc"]
        if cfg["enabled"]:
            missing = [f[1] for f in system["fields"] if f[2] in ("host", "id") and not cfg[f[0]]] + \
                      [s[1] for s in system["secrets"] if not cfg[f"{s[0]}_enc"]]
            if missing:
                raise ValueError(f"{system['label']}: fill in {', '.join(missing)} before turning it on")
        out[key] = cfg
    return out


def public(cfg: Dict[str, dict]) -> List[dict]:
    """The settings as the admin page gets them: never a secret, only whether one is stored."""
    return [{"key": key, "label": system["label"], "help": system["help"], "enabled": cfg[key]["enabled"],
             "fields": [{"key": f[0], "label": f[1], "kind": f[2], "help": f[4], "value": cfg[key][f[0]]} for f in system["fields"]],
             "secrets": [{"key": s[0], "label": s[1], "stored": bool(cfg[key][f"{s[0]}_enc"])} for s in system["secrets"]],
             "tools": [{"name": t["name"], "description": t["description"], "asks_first": _confirm(t)} for t in TOOLS if t["system"] == key]}
            for key, system in SYSTEMS.items()]


# ── talking to a system ──────────────────────────────────────────────────────────────────────────────────────
class _Conn:
    """One tool run's connection: the system's settings and the organization's outbound address rules."""

    def __init__(self, tenant_id: int, cfg: dict, allowlist: list):
        self.tenant_id, self.cfg, self.allowlist = tenant_id, cfg, allowlist

    def secret(self, name: str) -> str:
        return decrypt(self.cfg[f"{name}_enc"])

    async def send(self, method: str, url: str, headers: dict, body: Any = None, timeout: float = 30) -> dict:
        """Through the same guarded sender as workflow requests (address check, pinned IP, size cap, no credential
        or URL in an error). A timeout or 5xx is tried once more."""
        try:
            pinned = await asyncio.to_thread(wfhttp.assert_url_allowed, url, self.allowlist)
            # A private certificate authority the admin pasted is trusted for this system only, on top of the public ones.
            extra = {"verify": _trust(self.cfg["ca_cert"])} if self.cfg.get("ca_cert") else {}
            try:
                return await wfhttp._send(url, method, headers, body, pinned, True, timeout, **extra)
            except RetryableNodeError:
                await asyncio.sleep(1)
                return await wfhttp._send(url, method, headers, body, pinned, True, timeout, **extra)
        except (SSRFError, NodeError) as e:
            raise ToolError(str(e)[:200])


def _body(resp: dict) -> dict:
    return resp["body"] if isinstance(resp.get("body"), dict) else {}


async def _splunk(conn: _Conn, spl: str, days: int) -> list:
    form = {"search": spl if spl.startswith(("|", "search ")) else f"search {spl}", "exec_mode": "oneshot",
            "output_mode": "json", "count": ROWS, "max_time": 50, "earliest_time": f"-{days}d", "latest_time": "now"}
    resp = await conn.send("POST", f"https://{conn.cfg['host']}:{conn.cfg['port']}/services/search/jobs",
                           {"Authorization": f"Bearer {conn.secret('token')}", "Content-Type": "application/x-www-form-urlencoded"},
                           urlencode(form), timeout=60)
    if resp["status"] != 200 or not isinstance(_body(resp).get("results"), list):
        said = (_body(resp).get("messages") or [{}])[0]
        raise ToolError(f"Splunk did not run the search (HTTP {resp['status']})" + (f": {str(said.get('text'))[:300]}" if isinstance(said, dict) and said.get("text") else ""))
    return _body(resp)["results"]


async def splunk_signins(conn: _Conn, i: dict) -> list:
    return await _splunk(conn, f'{conn.cfg["signin_search"]} user="{i["user"]}" | sort - _time | table _time user src action app dest', i["days"])


async def splunk_search(conn: _Conn, i: dict) -> list:
    return await _splunk(conn, i["query"], i["days"])


_FALCON_TOKENS: Dict[tuple, tuple] = {}  # (tenant, host, client id) -> (token, expires at); per process


async def _falcon_token(conn: _Conn) -> str:
    key = (conn.tenant_id, conn.cfg["host"], conn.secret("client_id"))
    token, expires = _FALCON_TOKENS.get(key, ("", 0.0))
    if time.monotonic() < expires:
        return token
    resp = await conn.send("POST", f"https://{conn.cfg['host']}/oauth2/token", {"Content-Type": "application/x-www-form-urlencoded"},
                           urlencode({"client_id": conn.secret("client_id"), "client_secret": conn.secret("client_secret")}))
    token = _body(resp).get("access_token")
    if resp["status"] not in (200, 201) or not token:
        raise ToolError(f"CrowdStrike refused the API client (HTTP {resp['status']})")
    _FALCON_TOKENS[key] = (token, time.monotonic() + max(60, int(_body(resp).get("expires_in") or 600) - 60))
    return token


FALCON_POLL, FALCON_WAIT = 2.0, 50.0


async def _falcon(conn: _Conn, query: str, days: int) -> list:
    headers = {"Authorization": f"Bearer {await _falcon_token(conn)}", "Accept": "application/json"}
    jobs = f"https://{conn.cfg['host']}/humio/api/v1/repositories/{quote(conn.cfg['repository'], safe='')}/queryjobs"
    resp = await conn.send("POST", jobs, headers, {"queryString": query, "start": f"{days}d", "end": "now", "isLive": False})
    job = _body(resp).get("id")
    if resp["status"] != 200 or not job:
        raise ToolError(f"Next-Gen SIEM did not start the search (HTTP {resp['status']}): {str(resp.get('body'))[:300]}")
    waited = 0.0
    while True:  # the search runs on their side: read it until it says done
        resp = await conn.send("GET", f"{jobs}/{quote(str(job), safe='')}", headers)
        if resp["status"] != 200:
            raise ToolError(f"Next-Gen SIEM did not return the search (HTTP {resp['status']})")
        if _body(resp).get("done"):
            return _body(resp).get("events") or []
        if waited >= FALCON_WAIT:
            raise ToolError("the Next-Gen SIEM search did not finish in 50 seconds: narrow the query or the days")
        await asyncio.sleep(FALCON_POLL)
        waited += FALCON_POLL


async def crowdstrike_logons(conn: _Conn, i: dict) -> list:
    return await _falcon(conn, f'#event_simpleName=UserLogon UserName="{i["user"]}" | table([@timestamp, UserName, ComputerName, '
                               f'LogonType, RemoteAddressIP4, aid], limit={ROWS})', i["days"])


async def crowdstrike_search(conn: _Conn, i: dict) -> list:
    return await _falcon(conn, i["query"], i["days"])


async def databricks_sql(conn: _Conn, i: dict) -> list:
    resp = await conn.send("POST", f"https://{conn.cfg['host']}/api/2.0/sql/statements",
                           {"Authorization": f"Bearer {conn.secret('token')}", "Accept": "application/json"},
                           {"warehouse_id": conn.cfg["warehouse_id"], "statement": i["statement"], "wait_timeout": "30s",
                            "on_wait_timeout": "CANCEL", "row_limit": ROWS, "format": "JSON_ARRAY", "disposition": "INLINE"}, timeout=45)
    body = _body(resp)
    status = body.get("status") if isinstance(body.get("status"), dict) else {}
    if resp["status"] != 200 or status.get("state") != "SUCCEEDED":
        said = (status.get("error") or {}).get("message") or body.get("message") or ""
        raise ToolError(f"Databricks did not run the statement (HTTP {resp['status']}, {status.get('state') or 'no state'})" + (f": {str(said)[:300]}" if said else ""))
    columns = [c.get("name") for c in ((body.get("manifest") or {}).get("schema") or {}).get("columns") or [] if isinstance(c, dict)]
    return [dict(zip(columns, row)) if columns and isinstance(row, list) else row for row in (body.get("result") or {}).get("data_array") or []]


def _flat(obj: Any, prefix: str = "") -> dict:
    """A nested document as one row: {"rule": {"id": 1}} -> {"rule.id": 1}; lists are joined."""
    out: Dict[str, Any] = {}
    for k, v in (obj.items() if isinstance(obj, dict) else []):
        if isinstance(v, dict):
            out.update(_flat(v, f"{prefix}{k}."))
        else:
            out[f"{prefix}{k}"] = ", ".join(map(str, v)) if isinstance(v, list) else v
    return out


WAZUH_COLUMNS = ["timestamp", "agent.name", "predecoder.hostname", "rule.description", "rule.level", "rule.groups", "data.srcip", "data.srcuser",
                 "data.dstuser", "data.win.eventdata.targetUserName", "data.win.eventdata.ipAddress", "rule.id"]


async def _wazuh(conn: _Conn, lucene: str, days: int, columns: Optional[List[str]] = None) -> list:
    """A search of the alerts index (read-only by nature: it is the _search endpoint). `lucene` is a query string."""
    basic = base64.b64encode(f"{conn.cfg['username']}:{conn.secret('password')}".encode()).decode()
    resp = await conn.send("POST", f"https://{conn.cfg['host']}:{conn.cfg['port']}/wazuh-alerts-*/_search",
                           {"Authorization": f"Basic {basic}", "Content-Type": "application/json"},
                           {"size": ROWS, "sort": [{"timestamp": {"order": "desc"}}], "track_total_hits": True,
                            **({"_source": columns} if columns else {}),
                            "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{days}d"}}},
                                                          {"query_string": {"query": lucene}}]}}})
    hits = (_body(resp).get("hits") or {}).get("hits")
    if resp["status"] != 200 or not isinstance(hits, list):
        why = ((_body(resp).get("error") or {}).get("root_cause") or [{}])[0] if isinstance(_body(resp).get("error"), dict) else {}
        raise ToolError(f"Wazuh did not run the search (HTTP {resp['status']})" + (f": {str(why.get('reason'))[:300]}" if why.get("reason") else ""))
    rows = [_flat(h.get("_source")) for h in hits if isinstance(h, dict)]
    if columns:  # the same columns in the same order on every row, without the ones no row has
        keep = [c for c in columns if any(r.get(c) not in (None, "") for r in rows)]
        return [{c: r.get(c) for c in keep} for r in rows]
    # a free search returns whole alerts: the fields an analyst reads first lead, the rest follow
    return [{**{c: r[c] for c in WAZUH_COLUMNS if c in r}, **r} for r in rows]


async def wazuh_signins(conn: _Conn, i: dict) -> list:
    u = i["user"]
    return await _wazuh(conn, 'rule.groups:(authentication_success OR authentication_failed OR authentication_failures OR invalid_login) '
                              f'AND (data.dstuser:"{u}" OR data.srcuser:"{u}" OR data.win.eventdata.targetUserName:"{u}")',
                        i["days"], WAZUH_COLUMNS)


async def wazuh_host_alerts(conn: _Conn, i: dict) -> list:
    # the agent that reported it, or the host named in a forwarded log line (syslog collected by another agent)
    h = i["host"]
    return await _wazuh(conn, f'(agent.name:"{h}" OR predecoder.hostname:"{h}") AND rule.level:>={i["min_level"]}', i["days"], WAZUH_COLUMNS)


async def wazuh_search(conn: _Conn, i: dict) -> list:
    return await _wazuh(conn, i["query"], i["days"])


def _days(default: int, most: int) -> dict:
    return {"name": "days", "type": "number", "description": "how many days back", "default": default, "min": 1, "max": most}


_USER = {"name": "user", "type": "text", "description": "the user name or email exactly as the logs record it"}
TOOLS: List[Dict[str, Any]] = [
    {"key": "splunk_signins", "system": "splunk", "name": "Splunk: sign-ins of a user", "run": splunk_signins,
     "description": "Sign-ins (authentication events) of one user: time, source address, success or failure, application and destination.",
     "inputs": [_USER, _days(10, 90)]},
    {"key": "splunk_search", "system": "splunk", "name": "Splunk: search", "run": splunk_search,
     "description": "Runs a Splunk search (SPL): any question about events or logs held in Splunk.",
     "inputs": [{"name": "query", "type": "query", "description": "the SPL search, ending in a table or stats of the fields that answer the question"}, _days(7, 90)]},
    {"key": "crowdstrike_logons", "system": "crowdstrike", "name": "CrowdStrike: logons of a user", "run": crowdstrike_logons,
     "description": "Logons of one user on hosts with the Falcon sensor (UserLogon events): time, host, logon type and remote address.",
     "inputs": [{**_USER, "description": "the user name exactly as Falcon records it (no domain)"}, _days(10, 30)]},
    {"key": "crowdstrike_search", "system": "crowdstrike", "name": "CrowdStrike: Next-Gen SIEM search", "run": crowdstrike_search,
     "description": "Runs a Next-Gen SIEM query (CrowdStrike Query Language): any question about Falcon telemetry or logs held there.",
     "inputs": [{"name": "query", "type": "query", "description": "the query, ending in table() or groupBy() of the fields that answer the question"}, _days(7, 30)]},
    {"key": "wazuh_signins", "system": "wazuh", "name": "Wazuh: sign-ins of a user", "run": wazuh_signins,
     "description": "Sign-in alerts (successful and failed authentication) of one user from Wazuh: time, host, rule and source address.",
     "inputs": [_USER, _days(10, 90)]},
    {"key": "wazuh_host_alerts", "system": "wazuh", "name": "Wazuh: alerts on a host", "run": wazuh_host_alerts,
     "description": "Wazuh alerts raised on one host (agent), newest first: time, rule, level and the user or address involved.",
     "inputs": [{"name": "host", "type": "text", "description": "the host name exactly as Wazuh shows it (agent name, or the host in its logs)"}, _days(7, 90),
                {"name": "min_level", "type": "number", "description": "lowest rule level to include (3 = everything notable, 7 = high, 12 = critical)", "default": 3, "min": 0, "max": 15}]},
    {"key": "wazuh_search", "system": "wazuh", "name": "Wazuh: search alerts", "run": wazuh_search,
     "description": "Searches Wazuh alerts with a query the copilot writes: any question about what Wazuh detected.",
     "inputs": [{"name": "query", "type": "query", "description": "a Lucene query string over Wazuh alert fields, e.g. rule.groups:sshd AND data.srcip:203.0.113.9"}, _days(7, 90)]},
    {"key": "databricks_sql", "system": "databricks", "name": "Databricks: SQL statement", "run": databricks_sql,
     "description": "Runs one SQL SELECT statement on the organization's Databricks security lake.",
     "inputs": [{"name": "statement", "type": "query", "description": "one Databricks SQL SELECT statement with a LIMIT"}]},
]


def _confirm(tool: dict) -> bool:
    return any(i["type"] == "query" for i in tool["inputs"])


# ── what the chat uses ───────────────────────────────────────────────────────────────────────────────────────
async def settings_for(db: AsyncSession, tenant_id: int) -> Dict[str, dict]:
    return normalise((await db.execute(select(Tenant.copilot_tools).where(Tenant.id == tenant_id))).scalar())


def available(cfg: Dict[str, dict]) -> List[dict]:
    """The tools of the systems this organization has connected, as the copilot is told about them."""
    out = []
    for t in TOOLS:
        system = cfg[t["system"]]
        if system["enabled"]:
            extra = f" Tables: {system['tables']}" if t["key"] == "databricks_sql" and system.get("tables") else ""
            out.append({**t, "description": t["description"] + extra, "confirm": _confirm(t)})
    return out


def _key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(name or "").lower()).strip()


def find(tool_list: List[dict], name: Any) -> Optional[dict]:
    """By key, or by name as a model repeats it (case and punctuation may be lost)."""
    return next((t for t in tool_list if _key(name) and _key(name) in (_key(t["key"]), _key(t["name"]))), None)


# Words that make a message a request for outside data. A small model, asked "does this need a tool?", says yes
# to almost anything, so the question is only put to it for messages that look like one.
# ponytail: a word list plus the systems' names; replace with the model's judgment once it can be trusted.
_ASKS = re.compile(r"\b(log[ -]?[io]ns?|sign(ed)?[ -]?ins?|logged (in|on)|logs?|events?|search(es)?|quer(y|ies)|siem|"
                   r"telemetry|look ?up|tools?|last \d+ ?(h|d|hours?|days?|weeks?))\b", re.I)


def wanted(message: str, tool_list: List[dict]) -> bool:
    text = str(message or "").lower()
    return bool(_ASKS.search(text)) or any(t["system"] in text or SYSTEMS[t["system"]]["label"].lower() in text for t in tool_list)


def clean_inputs(tool: dict, raw: Any) -> Dict[str, Any]:
    """The inputs as the tool will get them; ValueError (for the analyst) when one is missing or not allowed."""
    raw = raw if isinstance(raw, dict) else {}
    out: Dict[str, Any] = {}
    for spec in tool["inputs"]:
        name, kind = spec["name"], spec["type"]
        value = raw.get(name)
        if value in (None, ""):
            value = spec.get("default")
        if value in (None, ""):
            raise ValueError(f"{name} is needed")
        if kind == "number":
            try:
                n = int(value)
            except (TypeError, ValueError):
                raise ValueError(f"{name} must be a whole number")
            lo, hi = spec.get("min"), spec.get("max")
            out[name] = min(max(n, 1 if lo is None else int(lo)), 365 if hi is None else int(hi))
        elif kind == "text":
            s = str(value).strip()
            if not _TEXT.fullmatch(s):
                raise ValueError(f"{name} may hold letters, digits, spaces and . _ @ : + - / only")
            out[name] = s
        else:
            s = str(value).strip()
            if not s or len(s) > 4000:
                raise ValueError(f"{name} must be 1 to 4000 characters")
            out[name] = s
    return out


def _cell(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float)):
        return v
    s = v if isinstance(v, str) else str(v)
    return s if len(s) <= CELL else s[:CELL] + "…"


def shape(rows: Any) -> dict:
    """What a system returned, as flat rows cut to size: it is data from outside, kept small and never executed."""
    rows = rows if isinstance(rows, list) else []
    out = [{str(k)[:60]: _cell(v) for k, v in list(r.items())[:COLUMNS]} if isinstance(r, dict) else {"value": _cell(r)}
           for r in rows[:ROWS]]
    return {"rows": out, "total": len(rows), "truncated": len(rows) >= ROWS}


async def run(db: AsyncSession, *, tenant_id: int, tool: dict, inputs: Dict[str, Any], case_id: Optional[int],
              user_id: int) -> dict:
    """Run one tool for one user. Returns {"ok", "tool", "inputs", "rows", "total", "truncated", "error"}; never
    raises for a failing system. Commits: each run is in the audit log with who asked and what was sent."""
    out = {"ok": False, "tool": tool["name"], "inputs": inputs, "rows": [], "total": 0, "truncated": False, "error": None}
    tenant = (await db.execute(select(Tenant).where(Tenant.id == tenant_id))).scalars().one()
    cfg = normalise(tenant.copilot_tools)[tool["system"]]
    allowlist = list(tenant.workflow_http_allowlist or [])
    recent = (await db.execute(select(func.count()).select_from(AuditLog).where(
        AuditLog.tenant_id == tenant_id, AuditLog.entity_type == "copilot_tool",
        AuditLog.created_at >= datetime.now(timezone.utc) - timedelta(hours=1)))).scalar() or 0
    await db.commit()  # nothing held while the outside system answers
    if not cfg["enabled"]:
        out["error"] = "this tool's system is no longer connected"
    elif recent >= PER_HOUR:
        out["error"] = f"the organization's limit of {PER_HOUR} tool runs an hour is reached"
    else:
        try:
            out.update(shape(await tool["run"](_Conn(tenant_id, cfg, allowlist), inputs)), ok=True)
        except ToolError as e:
            out["error"] = str(e)
        except Exception as e:  # a library error may quote the request: keep its type only
            out["error"] = f"the tool failed ({type(e).__name__})"
    await create_audit_log(db=db, entity_type="copilot_tool", entity_id=case_id or 0, action="run", tenant_id=tenant_id,
                           user_id=user_id, changes={"tool": tool["key"], "case_id": case_id,
                                                     "inputs": {k: str(v)[:1000] for k, v in inputs.items()},
                                                     **({"rows": out["total"]} if out["ok"] else {"error": out["error"]})})
    await db.commit()
    return out


def _asked(result: dict) -> str:
    given = ", ".join(f"{k}={v}" for k, v in (result.get("inputs") or {}).items())
    return f"{result['tool']} ({given})" if given else result["tool"]


def for_model(result: Optional[dict]) -> str:
    """The rows as the model reads them: one line per row, within a character budget."""
    if not result:
        return ""
    if not result.get("ok"):
        return f"Tool {_asked(result)} could not answer: {result.get('error')}. Say so; do not guess its result."
    rows = result["rows"]
    if not rows:
        return f"Tool {_asked(result)} returned no rows."
    lines, used = [], 0
    for row in rows[:MODEL_ROWS]:
        line = "; ".join(f"{k}={v}" for k, v in row.items() if v not in (None, ""))
        if used + len(line) > MODEL_CHARS:
            break
        lines.append(f"- {line}")
        used += len(line)
    head = f"Tool {_asked(result)} returned {result['total']} row(s)"
    if len(lines) < result["total"] or result.get("truncated"):
        head += f"; the first {len(lines)} are below, so totals you count from them are a lower bound"
    return head + ":\n" + "\n".join(lines)


def table(result: Optional[dict]) -> str:
    """What the analyst sees under the answer: which tool the data came from and its first rows."""
    if not result:
        return ""
    if not result.get("ok"):
        return f"*Tool {_asked(result)} failed: {result.get('error')}*"
    rows = result["rows"]
    head = f"*Tool: {_asked(result)} · {result['total']} row(s)" + (" or more" if result.get("truncated") else "") + "*"
    if not rows:
        return head
    cols = list(rows[0].keys())[:TABLE_COLUMNS]

    def cell(v: Any) -> str:
        return str("" if v is None else v).replace("|", "\\|").replace("\n", " ").replace("`", "'")[:80]
    lines = ["| " + " | ".join(cell(c) for c in cols) + " |", "|" + " --- |" * len(cols)]
    lines += ["| " + " | ".join(cell(r.get(c)) for c in cols) + " |" for r in rows[:TABLE_ROWS]]
    more = f"\n\n*{len(rows) - TABLE_ROWS} more row(s) not shown.*" if len(rows) > TABLE_ROWS else ""
    return head + "\n\n" + "\n".join(lines) + more


def describe(tool_list: List[dict]) -> str:
    """The tools as the model is told about them."""
    out = []
    for t in tool_list:
        ins = ", ".join(f"{i['name']} ({i['type']}: {i['description']})" for i in t["inputs"])
        out.append(f"- \"{t['name']}\": {t['description']} Inputs: {ins}." + (" Asks the analyst to confirm." if t.get("confirm") else ""))
    return "\n".join(out)


def demo() -> None:
    cfg = normalise({"splunk": {"enabled": True, "host": "s.example.com", "token_enc": "x"}})
    tools = available(cfg)
    assert [t["key"] for t in tools] == ["splunk_signins", "splunk_search"] and [t["confirm"] for t in tools] == [False, True]
    assert find(tools, "splunk sign-ins of a user") and find(tools, "splunk_search") and not find(tools, "search") and not find(tools, "")
    assert clean_inputs(tools[0], {"user": "j.doe@example.com", "days": "900"}) == {"user": "j.doe@example.com", "days": 90}
    for bad in ('x" | delete', "a\\b", "x'; DROP TABLE t", ""):
        try:
            clean_inputs(tools[0], {"user": bad})
        except ValueError:
            continue
        raise AssertionError(bad)
    assert wanted("what are the last 10 days logins for ana?", tools) and wanted("ask splunk about 1.2.3.4", tools)
    assert not wanted("what is the severity of this case?", tools) and not wanted("add a note: called the user", tools)
    r = {"ok": True, "tool": "T", "inputs": {"user": "a"}, "total": 1, "truncated": False, "rows": [{"user": "a", "src": "1.2.3.4|x"}]}
    assert "1.2.3.4\\|x" in table(r) and "src=1.2.3.4|x" in for_model(r)
    for bad in ({"splunk": {"enabled": True}}, {"splunk": {"host": "https://x"}}, {"databricks": {"warehouse_id": "a b"}}):
        try:
            validate(bad, normalise(None))
        except ValueError:
            continue
        raise AssertionError(bad)


if __name__ == "__main__":
    demo()
    print("ok")
