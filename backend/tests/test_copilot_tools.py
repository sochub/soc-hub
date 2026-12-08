"""Copilot tools. No live Splunk, Falcon or Databricks: the tools run against answers written from each vendor's
published API, through the settings API and a chat turn."""
import asyncio
import json
from urllib.parse import parse_qs, urlsplit

from sqlalchemy import delete, select

from app.db.session import AsyncSessionLocal, engine
from app.models.audit_log import AuditLog
from app.models.copilot_session import CopilotMessage, CopilotSession
from app.models.tenant import Tenant
from app.services import copilot_tools as ct
from app.workflows.nodes import http as wfhttp
from tests.audit_fixtures import hdr, run
from tests.test_copilot_chat import CHAT, EXECUTE, llm  # noqa: F401  (fixture)

SPLUNK, FALCON, DBX, WAZUH = "splunk.example.com", "api.eu-1.crowdstrike.com", "dbc-1.cloud.databricks.com", "wazuh.example.com"
TOOLS_URL = "/api/v1/copilot/tools"
CONNECT = {"splunk": {"enabled": True, "host": SPLUNK, "token": "tok-splunk"},
           "crowdstrike": {"enabled": True, "host": FALCON, "client_id": "cid", "client_secret": "csecret"},
           "wazuh": {"enabled": True, "host": WAZUH, "username": "soc_ro", "password": "tok-wazuh"},
           "databricks": {"enabled": True, "host": DBX, "warehouse_id": "wh1", "token": "tok-dbx",
                          "tables": "sec.auth_events(ts, user, src_ip)"}}


def test_inputs_settings_and_shapes():
    ct.demo()
    big = ct.shape([{"a": "x" * 999}] * 300)
    assert len(big["rows"]) == 200 and big["truncated"] and big["total"] == 300 and len(big["rows"][0]["a"]) == 301
    assert ct.available(ct.normalise(None)) == []  # nothing connected, nothing to discover
    shown = json.dumps(ct.public(ct.validate(CONNECT, ct.normalise(None))))
    assert "tok-" not in shown and "csecret" not in shown and "_enc" not in shown  # no secret leaves the server


class Systems:
    def __init__(self):
        self.calls, self.reads = [], 0

    async def send(self, url, method, headers, body, pinned_ip, secret=False, timeout=15):
        parts = urlsplit(url)
        self.calls.append((parts.hostname, method, parts.path, body, headers))
        ok = lambda data: {"status": 200, "headers": {}, "body": data}  # noqa: E731
        if parts.hostname == SPLUNK:
            assert parts.port == 8089 and headers["Authorization"] == "Bearer tok-splunk" and secret
            if "boom" in parse_qs(body)["search"][0]:
                return {"status": 400, "headers": {}, "body": {"messages": [{"type": "FATAL", "text": "Unknown search command 'boom'."}]}}
            return ok({"results": [{"_time": "2026-12-01T08:00:00", "user": "ana", "src": "203.0.113.9", "action": "success"},
                                   {"_time": "2026-11-30T23:10:00", "user": "ana", "src": "198.51.100.7", "action": "failure"}]})
        if parts.path == "/oauth2/token":
            assert parse_qs(body) == {"client_id": ["cid"], "client_secret": ["csecret"]}
            return {"status": 201, "headers": {}, "body": {"access_token": "tok-falcon", "expires_in": 1800}}
        if parts.hostname == FALCON and method == "POST":
            assert headers["Authorization"] == "Bearer tok-falcon"
            return ok({"id": "job-1"})
        if parts.hostname == FALCON:
            self.reads += 1  # not done on the first read
            return ok({"done": self.reads > 1, "events": [{"@timestamp": 1, "UserName": "ana", "ComputerName": "WS-12"}]})
        if parts.hostname == WAZUH:
            assert parts.port == 9200 and parts.path == "/wazuh-alerts-*/_search"
            assert headers["Authorization"] == "Basic " + __import__("base64").b64encode(b"soc_ro:tok-wazuh").decode()
            if "((" in body["query"]["bool"]["filter"][1]["query_string"]["query"]:
                return {"status": 400, "headers": {}, "body": {"error": {"root_cause": [{"reason": "Failed to parse query [((]"}]}}}
            return ok({"hits": {"total": {"value": 1}, "hits": [{"_source": {
                "timestamp": "2026-12-01T08:00:00.000+0000", "agent": {"name": "ws-12"}, "full_log": "noise",
                "rule": {"id": "5710", "level": 5, "description": "sshd: Attempt to login using a non-existent user", "groups": ["syslog", "sshd", "authentication_failed"]},
                "data": {"srcip": "203.0.113.9", "srcuser": "ana"}}}]}})
        if parts.hostname == DBX:
            assert headers["Authorization"] == "Bearer tok-dbx" and body["warehouse_id"] == "wh1"
            if "nope" in body["statement"]:
                return ok({"status": {"state": "FAILED", "error": {"message": "[TABLE_OR_VIEW_NOT_FOUND] nope"}}})
            return ok({"status": {"state": "SUCCEEDED"}, "manifest": {"schema": {"columns": [{"name": "user"}, {"name": "n"}]}},
                       "result": {"data_array": [["ana", "3"]]}})
        return {"status": 404, "headers": {}, "body": {}}


def _world(monkeypatch, body):
    """`body(c, w, systems)` with the three systems connected through the settings API."""
    systems = Systems()
    monkeypatch.setattr(wfhttp, "_send", systems.send)
    monkeypatch.setattr(wfhttp, "assert_url_allowed", lambda url, allowlist: None)
    monkeypatch.setattr(ct, "FALCON_POLL", 0.01)
    ct._FALCON_TOKENS.clear()

    async def wrapped(c, w):
        try:
            assert (await c.put(TOOLS_URL, headers=hdr(w, "analyst"), json=CONNECT)).status_code == 403
            saved = await c.put(TOOLS_URL, headers=hdr(w, "admin"), json=CONNECT)
            assert saved.status_code == 200, saved.text
            assert "tok-" not in saved.text and "csecret" not in saved.text
            await body(c, w, systems)
        finally:
            async with AsyncSessionLocal() as db:
                await db.execute(delete(CopilotSession).where(CopilotSession.tenant_id == w.ta))
                await db.execute(delete(AuditLog).where(AuditLog.tenant_id == w.ta, AuditLog.id > w.first_id))
                await db.commit()
    run(wrapped)
    asyncio.run(engine.dispose())


def test_settings_and_each_tool(monkeypatch):
    async def body(c, w, systems):
        admin = hdr(w, "admin")
        shown = {s["key"]: s for s in (await c.get(TOOLS_URL, headers=admin)).json()}
        assert all(s["enabled"] and all(x["stored"] for x in s["secrets"]) for s in shown.values())
        assert [t["asks_first"] for t in shown["splunk"]["tools"]] == [False, True]
        # a secret left empty keeps the stored one; a system cannot be turned on half filled in; a host is a host
        again = await c.put(TOOLS_URL, headers=admin, json={**CONNECT, "splunk": {"enabled": True, "host": SPLUNK}})
        assert again.status_code == 200 and {s["key"]: s for s in again.json()}["splunk"]["secrets"][0]["stored"]
        assert (await c.put(TOOLS_URL, headers=admin, json={**CONNECT, "databricks": {"enabled": True, "host": DBX, "warehouse_id": ""}})).status_code == 422
        assert (await c.put(TOOLS_URL, headers=admin, json={**CONNECT, "splunk": {"host": "https://x/y"}})).status_code == 422

        async with AsyncSessionLocal() as db:
            assert "tok-splunk" not in json.dumps((await db.execute(select(Tenant.copilot_tools).where(Tenant.id == w.ta))).scalar())
            tools = {t["key"]: t for t in ct.available(await ct.settings_for(db, w.ta))}
            assert len(tools) == 8 and ct.available(await ct.settings_for(db, w.tb)) == []
            assert "sec.auth_events" in tools["databricks_sql"]["description"]

            async def go(key, inputs):
                return await ct.run(db, tenant_id=w.ta, tool=tools[key], case_id=w.case, user_id=w.users["analyst"],
                                    inputs=ct.clean_inputs(tools[key], inputs))

            r = await go("splunk_signins", {"user": "ana"})
            assert r["ok"] and r["total"] == 2 and r["rows"][0]["src"] == "203.0.113.9", r
            form = parse_qs(systems.calls[-1][3])
            assert form["search"] == ['search tag=authentication user="ana" | sort - _time | table _time user src action app dest']
            assert form["earliest_time"] == ["-10d"] and form["exec_mode"] == ["oneshot"]

            r = await go("splunk_search", {"query": "index=auth | boom", "days": 3})
            assert not r["ok"] and "Unknown search command" in r["error"] and "tok-splunk" not in json.dumps(r)

            r = await go("crowdstrike_logons", {"user": "ana", "days": 400})
            assert r["ok"] and r["rows"][0]["ComputerName"] == "WS-12" and systems.reads == 2  # read again until done
            started = next(x for x in systems.calls if x[0] == FALCON and x[1] == "POST" and x[2].endswith("/queryjobs"))
            assert started[2] == "/humio/api/v1/repositories/search-all/queryjobs"
            assert started[3]["start"] == "30d" and 'UserName="ana"' in started[3]["queryString"]  # days held to the maximum
            await go("crowdstrike_search", {"query": "#event_simpleName=ProcessRollup2 | groupBy(aid)"})
            assert sum(1 for x in systems.calls if x[2] == "/oauth2/token") == 1  # the token is reused

            r = await go("wazuh_signins", {"user": "ana"})
            assert r["ok"] and r["rows"] == [{"timestamp": "2026-12-01T08:00:00.000+0000", "agent.name": "ws-12",
                                              "rule.description": "sshd: Attempt to login using a non-existent user", "rule.level": 5,
                                              "rule.groups": "syslog, sshd, authentication_failed", "data.srcip": "203.0.113.9",
                                              "data.srcuser": "ana", "rule.id": "5710"}], r
            asked = systems.calls[-1][3]
            assert asked["query"]["bool"]["filter"][0] == {"range": {"timestamp": {"gte": "now-10d"}}} and 'data.dstuser:"ana"' in asked["query"]["bool"]["filter"][1]["query_string"]["query"]
            r = await go("wazuh_host_alerts", {"host": "ws-12", "min_level": 0})
            assert r["ok"] and '(agent.name:"ws-12" OR predecoder.hostname:"ws-12") AND rule.level:>=0' == systems.calls[-1][3]["query"]["bool"]["filter"][1]["query_string"]["query"]
            r = await go("wazuh_search", {"query": "rule.groups:sshd AND (("})
            assert not r["ok"] and "Failed to parse query" in r["error"] and "tok-wazuh" not in json.dumps(r)

            r = await go("databricks_sql", {"statement": "SELECT user, count(*) n FROM sec.auth_events GROUP BY 1 LIMIT 5"})
            assert r["ok"] and r["rows"] == [{"user": "ana", "n": "3"}], r
            r = await go("databricks_sql", {"statement": "SELECT * FROM nope"})
            assert not r["ok"] and "TABLE_OR_VIEW_NOT_FOUND" in r["error"]

            logged = (await db.execute(select(AuditLog.changes, AuditLog.user_id).where(
                AuditLog.tenant_id == w.ta, AuditLog.entity_type == "copilot_tool").order_by(AuditLog.id))).all()
            assert len(logged) == 9 and {u for _, u in logged} == {w.users["analyst"]}
            assert logged[0][0]["tool"] == "splunk_signins" and logged[0][0]["rows"] == 2 and "error" in logged[1][0]
    _world(monkeypatch, body)


def test_chat_uses_a_tool_and_asks_before_a_query(monkeypatch, llm):  # noqa: F811
    async def body(c, w, systems):
        analyst = hdr(w, "analyst")
        sid = (await c.get(f"/api/v1/copilot/sessions/{w.case}", headers=analyst)).json()["id"]
        llm.clear()

        # a message that asks for nothing outside is answered without the extra model call, but knows the tools
        llm.replies = ["High."]
        await c.post(CHAT, headers=analyst, json={"session_id": sid, "message": "what is the severity?"})
        assert len(llm) == 1 and "Splunk: sign-ins of a user" in llm[0]["messages"][0]["content"] and not systems.calls
        llm.clear()

        # a plain-input tool runs by itself and the answer is written from its rows
        llm.replies = [json.dumps({"tool": "splunk: sign-ins of a user", "inputs": {"user": "ana", "days": 10}}), "Ana signed in twice."]
        r = await c.post(CHAT, headers=analyst, json={"session_id": sid, "message": "what are the last 10 days logins for ana?"})
        assert r.status_code == 200, r.text
        assert r.json()["content"].startswith("Ana signed in twice.") and "203.0.113.9" in r.json()["content"]
        assert not r.json().get("action") and "203.0.113.9" in llm[1]["messages"][0]["content"]

        # a value that could break out of the query is refused before anything is sent
        sent = len(systems.calls)
        llm.replies = [json.dumps({"tool": "splunk_signins", "inputs": {"user": 'x" | delete'}}), "I need the user name."]
        r = await c.post(CHAT, headers=analyst, json={"session_id": sid, "message": "logins?"})
        assert r.status_code == 200 and len(systems.calls) == sent and "failed" in r.json()["content"]

        # a free-form query is a card; nothing runs until Confirm, and the analyst can correct the query
        llm.replies = [json.dumps({"tool": "Splunk: search", "inputs": {"query": "index=auth | boom"}}), "Confirm to run it."]
        r = await c.post(CHAT, headers=analyst, json={"session_id": sid, "message": "search splunk for failed logins"})
        card = r.json()
        assert card["action"]["type"] == "run_tool" and card["action"]["params"] == {"tool": "splunk_search", "query": "index=auth | boom", "days": 7}
        assert len(systems.calls) == sent
        llm.replies = ["Two events for ana."]
        r = await c.post(EXECUTE, headers=analyst, json={"type": "run_tool", "message_id": card["id"],
                                                         "edits": {"query": "index=auth action=failure"}})
        assert r.status_code == 200 and r.json()["ok"], r.text
        assert parse_qs(systems.calls[-1][3])["search"] == ["search index=auth action=failure"]
        async with AsyncSessionLocal() as db:
            last = (await db.execute(select(CopilotMessage.content).where(CopilotMessage.session_id == sid)
                                     .order_by(CopilotMessage.id.desc()).limit(1))).scalar()
        assert last.startswith("Two events for ana.") and "198.51.100.7" in last
        assert (await c.post(EXECUTE, headers=analyst, json={"type": "run_tool", "message_id": card["id"]})).status_code == 409
    _world(monkeypatch, body)
