#!/usr/bin/env python3
"""Build the API fixtures for the static website demo (frontend `npm run build:demo`).

Creates a fictional tenant ("Greenbow Shrimp Co.", Forrest Gump themed) with made-up analysts, seeds synthetic incidents, plays a
demo story through the real API, then records the JSON of every GET the UI needs.

RUN ONLY AGAINST A THROWAWAY DATABASE: scripts/build-demo.sh starts one and tears it down. The
script refuses to run if the demo tenant already exists.

    python -m app.scripts.demo_fixtures > fixtures.json
"""
import asyncio
import contextlib
import json
import secrets
import sys
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select

import app.db.base  # noqa: F401 — register models
from app.auth import sessions
from app.core.security import get_password_hash, issue_access_token
from app.db.session import AsyncSessionLocal
from app.main import app
from app.models.case import Alert, Case, CaseLink, TimelineEvent
from app.models.case_asset import CaseAsset
from app.models.case_task import CaseTask
from app.models.containment import ContainmentAction
from app.models.copilot_session import CopilotMessage, CopilotSession
from app.models.device_evidence import DeviceEvidence
from app.models.ignored_indicator import IgnoredIndicator
from app.models.membership import TenantMembership
from app.models.notification import Notification
from app.models.playbook import PlaybookTemplate
from app.models.suppression_rule import SuppressionRule
from app.models.tenant import Tenant
from app.models.ticket_connection import TicketConnection
from app.models.user import User
from app.models.workflow import Workflow
from app.scripts import seed_incidents, seed_playbooks
from app.services import copilot_tools

# Fictional company and people, themed on Forrest Gump (no real company: "Bubba Gump" is a real chain).
SLUG = "greenbow-demo"
ORG = "Greenbow Shrimp Co."
PEOPLE = [("Forrest Gump", "forrest@greenbow.example", "admin"),
          ("Jenny Curran", "jenny@greenbow.example", "analyst"),
          ("Lt. Dan Taylor", "lt.dan@greenbow.example", "analyst"),
          ("Bubba Blue", "bubba@greenbow.example", "analyst")]
CASES = [
    ("Phishing: \"Your shrimp boat insurance has expired\"", "Three captains received the same lure; one clicked from the dock."),
    ("Impossible travel: Forrest signed in from Alabama, Maine and Santa Monica in one day",
     "Identity alert. Turns out he really is running across the country, but the Santa Monica login came from a VPN exit."),
    ("Ransomware note on SHRIMP-BOAT-01 navigation laptop", "EDR blocked encryption after 14 files; the boat is still at sea."),
    ("Credential stuffing against the Greenbow payroll portal", "Thousands of failed logins from a residential proxy network."),
    ("chocolate-box.exe flagged by EDR on the front desk PC", "Nobody knows what's inside. That's exactly the problem."),
    ("ICMP tunnel from PING-PONG-01 to an external host", "Ping-pong traffic all night long. Too regular to be a game."),
    ("Lt. Dan's account added to Domain Admins without a change ticket", "Privilege escalation alert from the directory audit log."),
    ("Bus-stop bench kiosk beaconing every 60 seconds", "The lobby kiosk talks to a host nobody recognizes."),
    ("Exfiltration attempt: shrimp recipe database (all of them)", "Large export of the recipes table to cloud storage."),
    ("Hurricane season backup check failed on SRV-ORDERS-01", "Nightly restore test failed; the boats only survive storms with backups."),
    ("Mailbox forwarding rule on Jenny's account to an external address", "Rule created from an unfamiliar device. Jenny says it wasn't her."),
    ("Rogue Wi-Fi \"Greenbow-Free-WiFi\" at the Savannah office", "Evil-twin access point spotted near the waiting area."),
    ("Fake \"fruit company\" investment email to finance", "Wire-transfer request impersonating our investment advisor."),
    ("DDoS against the shrimp-orders API", "Order page timing out during the lunch rush."),
    ("Bubba's laptop: new persistence via scheduled task", "Scheduled task launches an unsigned updater every boot."),
]
COMMENTS = [
    "Picked this up. Running through the logs end to end, and then I'll just keep running. 🏃",
    "Lt. Dan thinks it's a false positive. Checking anyway, he said that about the hurricane too.",
    "Bubba listed every shrimp-related domain the user visited. It's a **long** list:\n- shrimp-cocktail.example\n- shrimp-gumbo.example\n- shrimp-burger.example",
    "Jenny confirmed she didn't create that rule. Rotating her credentials now.",
    "Asset owner is out on the shrimp boat with no signal. Waiting for confirmation.",
    "Mama always said to check the hash before trusting a file. Hash is unknown to every source. 🍫",
    "Blocked at the proxy. Watching for the beacon to stop:\n```\nGET https://update-portal.example/c2 200 (every 60s)\n```",
    "Contained. Writing up lessons learned while it's fresh.",
]


def siem_alerts(now: datetime) -> list[dict]:
    """Alerts as SIEMs actually send them (webhook or a pull workflow): each payload is shaped like that product's
    output, with Greenbow's fictional users and hosts and documentation-range IPs and example domains."""
    t = lambda minutes: (now - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    return [
        {"source": "Splunk ES", "external_id": "6E1C3F7A-2B44-4C1D-9E0B-5A8D2F1E7C44@@notable@@a91f0c2e", "minutes": 7,
         "severity": "high", "title": "Brute force access behavior detected against the Greenbow VPN",
         "payload": {"search_name": "Access - Brute Force Access Behavior Detected - Rule", "rule_name": "Brute Force Access Behavior Detected",
                     "security_domain": "access", "urgency": "high", "status_label": "New", "owner": "unassigned",
                     "src": "198.51.100.23", "dest": "vpn.greenbow.example", "user": "jenny@greenbow.example", "app": "GlobalProtect",
                     "count": 312, "failure": 309, "success": 3, "orig_time": t(9),
                     "annotations": {"mitre_attack": ["T1110.003"], "kill_chain_phases": ["Exploitation"]},
                     "drilldown_search": "| tstats count from datamodel=Authentication where Authentication.src=198.51.100.23 by Authentication.user"}},
        {"source": "Microsoft Sentinel", "external_id": "c8f2d6e0-41b7-4a5e-8f3c-2d9e7b1a6f30", "minutes": 18,
         "severity": "critical", "title": "Mass download by a single user from the Greenbow SharePoint (incident 1287)",
         "payload": {"name": "c8f2d6e0-41b7-4a5e-8f3c-2d9e7b1a6f30", "type": "Microsoft.SecurityInsights/Incidents",
                     "properties": {"incidentNumber": 1287, "title": "Mass download by a single user", "severity": "High",
                                    "status": "New", "createdTimeUtc": t(18), "firstActivityTimeUtc": t(41), "lastActivityTimeUtc": t(20),
                                    "additionalData": {"alertsCount": 2, "tactics": ["Exfiltration", "Collection"],
                                                       "alertProductNames": ["Microsoft Defender for Cloud Apps"]},
                                    "description": "lt.dan@greenbow.example downloaded 1,284 files from the 'Shrimp Recipes' site in 20 minutes.",
                                    "labels": [{"labelName": "insider-risk", "labelType": "User"}],
                                    "relatedAnalyticRuleIds": ["/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/soc/providers/Microsoft.OperationalInsights/workspaces/greenbow-sentinel/providers/Microsoft.SecurityInsights/alertRules/5b7e1c90-mass-download"]}}},
        {"source": "Elastic Security", "external_id": "b3b0f0d4c3a1e8f2d5c7a9e1b4d6f8a0c2e4f6a8", "minutes": 26,
         "severity": "high", "title": "Suspicious PowerShell encoded command on SHRIMP-BOAT-02",
         "payload": {"@timestamp": t(26), "kibana.alert.rule.name": "Suspicious PowerShell Encoded Command",
                     "kibana.alert.rule.rule_id": "9a1e0a2b-5c3d-4e6f-8a7b-0c1d2e3f4a5b", "kibana.alert.severity": "high",
                     "kibana.alert.risk_score": 73, "kibana.alert.workflow_status": "open",
                     "host": {"name": "SHRIMP-BOAT-02", "os": {"family": "windows"}},
                     "user": {"name": "bubba", "domain": "GREENBOW"},
                     "process": {"name": "powershell.exe", "command_line": "powershell.exe -NoP -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
                                 "parent": {"name": "WINWORD.EXE"}},
                     "threat": [{"framework": "MITRE ATT&CK", "tactic": {"id": "TA0002", "name": "Execution"},
                                 "technique": [{"id": "T1059", "name": "Command and Scripting Interpreter",
                                                "subtechnique": [{"id": "T1059.001", "name": "PowerShell"}]}]}]}},
        {"source": "Wazuh", "external_id": "1730197442.4021337", "minutes": 34,
         "severity": "medium", "title": "sshd brute force on srv-orders-01 (non-existent users)",
         "payload": {"timestamp": t(34), "rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system. Non existent user.",
                                                  "groups": ["syslog", "sshd", "authentication_failures"], "firedtimes": 8,
                                                  "mitre": {"id": ["T1110"], "tactic": ["Credential Access"], "technique": ["Brute Force"]}},
                     "agent": {"id": "004", "name": "srv-orders-01", "ip": "10.20.4.11"},
                     "data": {"srcip": "203.0.113.9", "srcuser": "shrimpadmin"},
                     "full_log": "sshd[2214]: Invalid user shrimpadmin from 203.0.113.9 port 51544",
                     "location": "/var/log/auth.log"}},
        {"source": "Splunk ES", "external_id": "0B7D9E21-8F63-4A0C-B1E5-7C2F4A9D3E18@@notable@@4c7e2a90", "minutes": 52,
         "severity": "medium", "title": "Excessive DNS queries from FRONT-DESK-PC to a single new domain",
         "payload": {"search_name": "Network - Excessive DNS Queries - Rule", "security_domain": "network", "urgency": "medium",
                     "src": "10.20.1.42", "src_nt_host": "FRONT-DESK-PC", "query": "x7f3.cdn-track.example.net", "count": 4182,
                     "unique_subdomains": 3907, "orig_time": t(55), "annotations": {"mitre_attack": ["T1071.004", "T1048"]}}},
        {"source": "Microsoft Sentinel", "external_id": "5a1f9b3c-77d2-4e08-9c64-1b2a3c4d5e6f", "minutes": 75,
         "severity": "low", "title": "Inbox rule forwards mail to an external address (incident 1286)",
         "payload": {"name": "5a1f9b3c-77d2-4e08-9c64-1b2a3c4d5e6f", "type": "Microsoft.SecurityInsights/Incidents",
                     "properties": {"incidentNumber": 1286, "title": "Suspicious inbox forwarding rule", "severity": "Low",
                                    "status": "New", "createdTimeUtc": t(75),
                                    "additionalData": {"alertsCount": 1, "tactics": ["Collection"], "alertProductNames": ["Microsoft Defender for Office 365"]},
                                    "description": "A rule on jenny@greenbow.example forwards messages containing 'invoice' to bait-orders@mail.example.org."}}},
    ]


def themed_case(i: int) -> tuple[str, str]:
    title, desc = CASES[i % len(CASES)]
    return (title if i < len(CASES) else f"{title} (again)"), desc
STORY_EVENTS = [  # (hours after case creation, ATT&CK category, title, ATT&CK technique)
    (0, "initial_access", "Phishing link opened on the dock from a fake insurance email", "T1566.002"),
    (1, "execution", "PowerShell download cradle spawned by Office", "T1059.001"),
    (2, "persistence", "Scheduled task created for updater.exe", "T1053"),
    (3, "credential_access", "LSASS memory read by unsigned binary", "T1003"),
    (5, "command_and_control", "HTTPS beacon to update-portal.example every 60s", "T1071"),
    (7, "remediation", "Host isolated and credentials rotated", None),
]


COPILOT_CASE: int | None = None  # set by new_features: the case with the recorded copilot chat


async def setup() -> tuple[int, str]:
    async with AsyncSessionLocal() as db:
        if (await db.execute(select(Tenant).where(Tenant.slug == SLUG))).scalars().first():
            sys.exit(f"Tenant {SLUG} already exists: run this against a throwaway database only.")
        t = Tenant(name=ORG, slug=SLUG)
        db.add(t)
        await db.flush()
        for name, email, role in PEOPLE:
            u = User(email=email, full_name=name, is_active=True,
                     hashed_password=get_password_hash(secrets.token_urlsafe(24)))
            db.add(u)
            await db.flush()
            db.add(TenantMembership(user_id=u.id, tenant_id=t.id, role=role))
        await db.commit()
        tid = t.id
    await seed_playbooks.seed()
    async with AsyncSessionLocal() as db:
        await seed_incidents.seed(db, tid, 30, 30, alerts=8)
        # Two more clients for the MSSP portfolio: Forrest works in both.
        forrest = (await db.execute(select(User).where(User.email == PEOPLE[0][1]))).scalars().one()
        for name, slug, role, n in (("Jenny's Bait & Tackle", "jennys-bait-demo", "admin", 9),
                                    ("Lt. Dan's Marine Supply", "ltdan-marine-demo", "analyst", 6)):
            other = Tenant(name=name, slug=slug)
            db.add(other)
            await db.flush()
            db.add(TenantMembership(user_id=forrest.id, tenant_id=other.id, role=role))
            await db.commit()
            await seed_incidents.seed(db, other.id, n, 20, alerts=3)
        # Re-dress the generic seed in the Greenbow story: titles, descriptions, comments, alerts.
        for i, case in enumerate((await db.execute(select(Case).where(Case.tenant_id == tid).order_by(Case.id))).scalars()):
            case.title, case.description = themed_case(i)
        comments = (await db.execute(select(TimelineEvent).join(Case, Case.id == TimelineEvent.case_id).where(
            Case.tenant_id == tid, TimelineEvent.event_type == "comment").order_by(TimelineEvent.id))).scalars()
        for i, ev in enumerate(comments):
            ev.content = COMMENTS[i % len(COMMENTS)]
        for i, alert in enumerate((await db.execute(select(Alert).where(Alert.tenant_id == tid).order_by(Alert.id))).scalars()):
            alert.title = CASES[(i * 2 + 1) % len(CASES)][0]
        # Pending alerts from the SIEMs, newest first in the Alerts queue.
        now = datetime.now(timezone.utc)
        for a in siem_alerts(now):
            db.add(Alert(tenant_id=tid, source=a["source"], external_id=a["external_id"], title=a["title"], severity=a["severity"],
                         status="pending", payload=a["payload"], created_at=now - timedelta(minutes=a["minutes"])))
        for pattern, note, days in (("203.0.113.0/24", "Shared CDN addresses", 62), ("*.cdn.example", "Static files of our website", -4)):
            db.add(IgnoredIndicator(tenant_id=tid, pattern=pattern, note=note, expires_at=now + timedelta(days=days)))
        await db.commit()
        # Alert pre-triage in "score only": the queue shows priorities, verdicts and reasons, nothing is acted on.
        from app.services import pretriage
        t = (await db.execute(select(Tenant).where(Tenant.id == tid))).scalars().one()
        t.alert_pretriage = {"mode": "score", "promote_at": 85, "dismiss_at": 90,
                             "enabled_at": (now - timedelta(days=2)).isoformat()}
        await db.commit()
        await pretriage.stamp(db, tid, limit=5000)  # kind and device of every alert, for the alerts dashboard
        await pretriage.sweep_tenant(db, tid, t.alert_pretriage, ai=_DemoVerdicts(), now=now)
        # The API only accepts tokens of a live server-side session.
        owner = (await db.execute(select(User).where(User.email == PEOPLE[0][1]))).scalars().one()
        row, _refresh = await sessions.create_session(db, owner, kind="web", amr="pwd", tenant_id=tid)
        await db.commit()
    return tid, issue_access_token(owner, tid, sid=row.id)


class _DemoVerdicts:
    """Stands in for the model while the fixtures are recorded (no model runs in the demo build)."""
    _BY_SEVERITY = {"critical": ("malicious", "The alert data shows an attack technique and its result."),
                    "high": ("malicious", "The alert data shows an attack technique in progress."),
                    "medium": ("suspicious", "Nothing in the alert data shows why this would be expected."),
                    "low": ("benign", "The alert data shows a routine job that finished normally.")}

    async def pretriage_alert(self, data: dict) -> dict:
        verdict, reason = self._BY_SEVERITY.get(data.get("severity"), ("suspicious", "Not enough to say it is expected."))
        return {"verdict": verdict, "reason": reason}


async def story(c: httpx.AsyncClient, tid: int) -> list[int]:
    """Enrich three cases through the API so tasks, ATT&CK, assets, report and activity are populated."""
    async with AsyncSessionLocal() as db:
        cases = (await db.execute(select(Case).where(Case.tenant_id == tid).order_by(Case.created_at.desc()))).scalars().all()
        pb = (await db.execute(select(PlaybookTemplate.id).where(PlaybookTemplate.tenant_id.is_(None),
                                                                 PlaybookTemplate.name.like("Phishing%")))).scalars().first()
    def ok(r: httpx.Response):
        r.raise_for_status()
        return r.json()

    await c.put("/api/v1/tenants/current/report-branding", json={"org_name": f"{ORG} Security", "accent": "#0f766e"})
    imported = ok(await c.post("/api/v1/playbooks/import", json={"template_ids": [pb]}))
    local_pb = (imported.get("imported_ids") or [None])[0]
    # One template per vendor, with placeholder parameters (installed disabled, as in real installs).
    catalog, seen = ok(await c.get("/api/v1/workflows/templates")), set()
    for t in catalog:
        if t.get("vendor") in seen or len(seen) >= 8:
            continue
        seen.add(t.get("vendor"))
        params = {p["key"]: p.get("default") or p.get("placeholder") or "example" for p in t.get("params") or []}
        r = await c.post(f"/api/v1/workflows/templates/{t['key']}/install", json={"params": params})
        if r.status_code >= 300:
            print(f"template {t['key']}: {r.status_code} {r.text[:200]}")  # stdout is stderr here
    # Two playbook tasks run a workflow from the case (enabled, so Run shows): blocking the lure's host at Cloudflare and
    # revoking the clicker's Entra sessions.
    links = {}
    for key, params, words in (("cloudflare-block-ip", {"ACCOUNT_ID": "0123456789abcdef0123456789abcdef"}, "block malicious"),
                               ("entra-revoke-sessions", {}, "reset credentials")):
        r = await c.post(f"/api/v1/workflows/templates/{key}/install", json={"params": params})
        if r.status_code < 300:
            links[words] = r.json()["workflow"]["id"]
        else:  # installed earlier in the story (one template per vendor): reuse it
            name = next(t["name"] for t in catalog if t["key"] == key)
            links[words] = next((w["id"] for w in ok(await c.get("/api/v1/workflows/")) if w["name"] == name), None)
    links = {k: v for k, v in links.items() if v}
    async with AsyncSessionLocal() as db:
        for wf in (await db.execute(select(Workflow).where(Workflow.id.in_(list(links.values()) or [-1])))).scalars():
            wf.enabled = True
        await db.commit()
    if local_pb and links:
        pb_full = ok(await c.get(f"/api/v1/playbooks/{local_pb}"))
        tasks_in = [{"phase": t["phase"], "title": t["title"], "description": t.get("description"), "order": t["order"],
                     "workflow_id": next((wid for w, wid in links.items() if t["title"].lower().startswith(w)), None)}
                    for t in pb_full["tasks"]]
        ok(await c.put(f"/api/v1/playbooks/{local_pb}", json={"tasks": tasks_in}))
    hero = [x for x in cases if x.status.value in ("closed", "resolved")][:2] + [x for x in cases if x.status.value == "in_progress"][:1]
    hero_titles = ["Phishing: \"Your shrimp boat insurance has expired\"", "Phishing: fake Shrimp Festival ticket giveaway",
                   "Phishing: \"Hurricane relief\" donation link sent to all captains"]
    for case, title in zip(hero, hero_titles):
        base = f"/api/v1/cases/{case.id}"
        await c.put(base, json={"title": title, "description": "Captain clicked a lure on the dock; the payload "
                                 "beaconed out until SHRIMP-BOAT-01 was isolated."})
        if local_pb:
            tasks = ok(await c.post(f"{base}/apply-playbook/{local_pb}"))
            done = len(tasks) if case.status.value in ("closed", "resolved") else len(tasks) // 2
            for t in tasks[:done]:
                await c.put(f"{base}/tasks/{t['id']}", json={"status": "done"})
        start = case.created_at
        for h, cat, title, technique in STORY_EVENTS:
            await c.post(f"{base}/events", json={"event_date": (start + timedelta(hours=h)).isoformat(), "title": title,
                                                 "category": cat, "technique": technique, "source": "EDR",
                                                 "flagged": cat == "initial_access"})
        for name, ip, status in (("SHRIMP-BOAT-01", "192.0.2.45", "compromised"), ("SRV-ORDERS-01", "198.51.100.23", "not_compromised")):
            await c.post(f"{base}/assets", json={"name": name, "ip": ip, "compromise_status": status})
        await c.post(f"{base}/timeline", json={"event_type": "comment", "content":
                     "Beacon confirmed in proxy logs:\n```\nGET https://update-portal.example/c2 200 (every 60s)\n```\nIsolating **SHRIMP-BOAT-01** now. Forrest, please stop running long enough to reboot it."})
        await c.put(f"{base}/report", json={
            "executive_summary": "A shrimp-boat captain opened a fake insurance renewal email. The payload set up a beacon "
                                 "to an external host; SHRIMP-BOAT-01 was isolated and credentials rotated the same day.",
            "impact": "One navigation laptop compromised. The shrimp recipe database was not accessed.",
            "lessons_learned": "Block newly registered domains at the proxy; add boat-insurance lures to awareness training.",
            "tlp": "amber"})
    await new_features(c, tid, [x.id for x in hero])
    return [x.id for x in cases]


async def new_features(c: httpx.AsyncClient, tid: int, hero_ids: list[int]) -> None:
    """Data for suppression, ticketing, containment, task results and the portfolio. Vendor calls can't run here,
    so the rows they would produce (ticket links, containment, task results) are written directly."""
    now = datetime.now(timezone.utc)
    await c.put("/api/v1/containment/policy", json={"enabled": True, "daily_cap": 25, "max_targets_per_case": 5, "protected": [
        {"kind": "user", "pattern": "forrest@greenbow.example", "note": "CEO"}, {"kind": "host", "pattern": "dc-*", "note": "domain controllers"},
        {"kind": "ip", "pattern": "10.20.0.0/16", "note": "boat navigation network"}]})
    await c.put("/api/v1/ticketing/connection", json={"provider": "jira", "base_url": "https://greenbow.atlassian.net",
                                                      "credentials": {"email": "soc@greenbow.example", "token": "demo"},
                                                      "settings": {"project_key": "SEC"}, "auto_create_min_severity": "high"})
    # Placeholder values: the API only ever returns names, hosts and descriptions, never the value.
    for name, host, note in (("CROWDSTRIKE_API", "api.crowdstrike.com", "Falcon API client for containment"),
                             ("SLACK_WEBHOOK", "hooks.slack.com", "Fallback channel for paging")):
        await c.post("/api/v1/secrets/", json={"name": name, "value": "demo-placeholder", "allowed_hosts": [host],
                                               "description": note})
    # AI settings (Settings > Copilot): what is normal at Greenbow, and the systems the copilot may ask.
    for path, body in (
            ("/api/v1/ai/profile", {"profile":
                "Critical systems: SRV-ORDERS-01 (order database), the SHRIMP-BOAT-* navigation laptops.\n"
                "Privileged accounts: forrest@greenbow.example, lt.dan@greenbow.example.\n"
                "Known scanners: 192.0.2.0/28 (boat-yard vulnerability scanner, weekly on Sunday night).\n"
                "Backups: nightly restore test on SRV-ORDERS-01 at 02:00.\n"
                "Our domains: greenbow.example. Our ranges: 10.20.0.0/16."}),
            ("/api/v1/copilot/tools", {
                "wazuh": {"enabled": True, "host": "wazuh-indexer.greenbow.example", "port": 9200, "username": "soc-hub-read",
                          "password": "demo-placeholder"},
                "splunk": {"enabled": True, "host": "greenbow.splunkcloud.com", "port": 8089, "signin_search": "tag=authentication",
                           "token": "demo-placeholder"}})):
        r = await c.put(path, json=body)
        if r.status_code >= 300:
            print(f"{path}: {r.status_code} {r.text[:200]}")  # stdout is stderr here
    rules = [("Okta: Forrest's cross-country runs", [{"field": "source", "op": "equals", "value": "okta"},
                                                      {"field": "title", "op": "contains", "value": "impossible travel"}],
              "He really is running across the country.", 14, 30),
             ("Vulnerability scanner on the dock network", [{"field": "payload.src_ip", "op": "in_cidr", "value": "192.0.2.0/28"}],
              "Approved weekly scan from the boat-yard scanner.", 41, None)]
    async with AsyncSessionLocal() as db:
        for name, conds, reason, hits, days in rules:
            db.add(SuppressionRule(tenant_id=tid, name=name, conditions=conds, reason=reason, hit_count=hits,
                                   last_hit_at=now - timedelta(hours=3), expires_at=now + timedelta(days=days) if days else None))
        await db.flush()
        first_rule = (await db.execute(select(SuppressionRule.id).where(SuppressionRule.tenant_id == tid)
                                       .order_by(SuppressionRule.id))).scalars().first()
        for a in (await db.execute(select(Alert).where(Alert.tenant_id == tid, Alert.status == "pending")
                                   .order_by(Alert.id).limit(2))).scalars():
            a.status, a.suppression_rule_id = "dismissed", first_rule
            a.dismiss_reason = f"Suppressed by rule #{first_rule}: {rules[0][0]}"
        conn = (await db.execute(select(TicketConnection).where(TicketConnection.tenant_id == tid))).scalars().one()
        n = 41
        for cid in hero_ids:  # tickets belong to tasks: the password reset goes to IT in Jira
            for t in (await db.execute(select(CaseTask).where(CaseTask.case_id == cid, CaseTask.title.like("Reset credentials%"))
                                       .order_by(CaseTask.id))).scalars():
                done = t.status == "done"
                db.add(CaseLink(case_id=cid, task_id=t.id, tenant_id=tid, connection_id=conn.id, system="jira",
                                external_id=f"SEC-{n}", url=f"https://greenbow.atlassian.net/browse/SEC-{n}",
                                remote_status="Done" if done else "In Progress", remote_closed=done, last_synced_at=now,
                                pushed_case_status=t.status))
                db.add(TimelineEvent(case_id=cid, event_type="ticket_comment", content=(
                    f"**Bubba Blue** in Jira SEC-{n} (task *{t.title}*):\n\nCaptain's password is reset; MFA re-enrolled "
                    "on the boat tablet. Waiting for him to sign in again.")))
                n += 1
        main = hero_ids[-1]
        for kind, target, action, status, reason in (
                ("host", "SHRIMP-BOAT-01", "Contain host (CrowdStrike)", "active", None),
                ("user", "forrest@greenbow.example", "Suspend user (Okta)", "blocked",
                 "forrest@greenbow.example is protected by the containment policy: user forrest@greenbow.example (CEO)"),
                ("ip", "203.0.113.77", "Block IP (Cloudflare)", "released", None)):
            db.add(ContainmentAction(tenant_id=tid, case_id=main, action=action, target_kind=kind, target=target,
                                     status=status, reason=reason, released_at=now if status == "released" else None,
                                     release_hint="Lift containment in the Falcon console." if kind == "host" else None))
        for cid in hero_ids:
            for t in (await db.execute(select(CaseTask).where(CaseTask.case_id == cid, CaseTask.workflow_id.isnot(None))
                                       .order_by(CaseTask.id))).scalars():
                if t.title.lower().startswith("block malicious"):
                    t.status, t.completed_at = "done", now
                    t.result = "Cloudflare account IP Access rule (block, all zones) for 203.0.113.77: HTTP 200."
                    t.result_status, t.result_at = "ok", now
                elif t.status == "done":
                    t.result = "Entra containment for jenny@greenbow.example: sessions revoked (HTTP 204)."
                    t.result_status, t.result_at = "ok", now
        # The bell's inbox: a mention, an assignment and an SLA breach for Forrest (the demo user).
        who = {u.email: u.id for u in (await db.execute(select(User).where(User.email.in_([p[1] for p in PEOPLE])))).scalars()}
        me, jenny, bubba = who[PEOPLE[0][1]], who.get("jenny@greenbow.example"), who.get("bubba@greenbow.example")
        for minutes, case_id, type_, actor, summary in (
                (12, main, "mention", jenny, f"Jenny Curran mentioned you on case #{main}"),
                (95, hero_ids[0], "assigned", bubba, f"Bubba Blue assigned you task \"Reset credentials for any user who entered them\" on case #{hero_ids[0]}"),
                (300, main, "sla_breach", None, f"Case #{main} breached its resolution SLA")):
            db.add(Notification(tenant_id=tid, user_id=me, case_id=case_id, type=type_, actor_id=actor, summary=summary,
                                created_at=now - timedelta(minutes=minutes)))
        # Copilot: the demo has no model behind it, so it ships two recorded conversations (fictional, like the rest).
        general = CopilotSession(tenant_id=tid, user_id=me, case_id=None)
        on_case = CopilotSession(tenant_id=tid, user_id=me, case_id=main, shared=True)
        db.add_all([general, on_case])
        await db.flush()
        # What a Wazuh lookup returns, as the copilot shows it under its answer (the demo runs no tool).
        day = lambda d, hm: (now - timedelta(days=d)).strftime(f"%Y-%m-%dT{hm}:00Z")  # noqa: E731
        signins = copilot_tools.table({
            "ok": True, "tool": "Wazuh: sign-ins of a user", "inputs": {"user": "capt.bubba", "days": 10}, "total": 5, "truncated": False,
            "rows": [{"timestamp": day(d, hm), "data.srcip": ip, "rule.description": what, "rule.level": level, "agent.name": "SHRIMP-BOAT-01"}
                     for d, hm, ip, what, level in (
                         (1, "06:12", "10.20.1.42", "Windows logon success.", 3),
                         (2, "22:41", "203.0.113.77", "Windows logon success.", 3),
                         (2, "22:03", "203.0.113.77", "Logon failure: unknown user or bad password.", 5),
                         (2, "22:02", "203.0.113.77", "Logon failure: unknown user or bad password.", 5),
                         (6, "05:58", "10.20.1.42", "Windows logon success.", 3))]})
        for sess, role, content, action, ago, asker in (
                (general, "assistant", f"**Morning, Forrest.** Three phishing cases (#{hero_ids[0]}, #{hero_ids[1]} and "
                 f"#{main}) share `update-portal.example`, so they are probably one campaign.", None, 40, None),
                (general, "user", "Which of the phishing cases needs me first?", None, 38, me),
                (general, "assistant", f"**#{main}**: it is still in progress, with an active host containment on "
                 f"SHRIMP-BOAT-01 and a password reset waiting in Jira. #{hero_ids[0]} and #{hero_ids[1]} are already "
                 "resolved.", None, 37, None),
                (on_case, "user", "What do we know about the beacon on SHRIMP-BOAT-01?", None, 20, me),
                (on_case, "assistant", "The proxy log in the activity feed shows `GET https://update-portal.example/c2` "
                 "every 60 seconds until the host was contained. `update-portal.example` is not on this case yet.", None, 19, None),
                (on_case, "user", "Add it as an artifact.", None, 18, me),
                (on_case, "assistant", "Here is the artifact. Nothing is written until you confirm.",
                 {"type": "add_artifact", "summary": "Add the C2 domain seen in the proxy log",
                  "params": {"value": "update-portal.example", "artifact_type": "domain"}}, 17, None),
                # The chat is shared: Jenny asks next, and the copilot answers from the connected Wazuh.
                (on_case, "user", "What are the last 10 days of sign-ins for capt.bubba in Wazuh?", None, 9, jenny),
                (on_case, "assistant", "**capt.bubba** signed in to SHRIMP-BOAT-01 three times in the last 10 days. Two are from the "
                 "dock network (`10.20.1.42`). The third is from `203.0.113.77`, an outside address, after two failed attempts from "
                 "the same address a few minutes earlier.\n\n" + signins, None, 8, None),
                (on_case, "user", "Search Wazuh for any other host that talked to update-portal.example.", None, 5, jenny),
                (on_case, "assistant", "Here is the search. Nothing runs until you confirm.",
                 {"type": "run_tool", "summary": "Run the tool: Wazuh: search alerts",
                  "params": {"tool": "wazuh_search", "query": "data.url:*update-portal.example* AND NOT agent.name:SHRIMP-BOAT-01",
                             "days": 10}}, 4, None)):
            db.add(CopilotMessage(session_id=sess.id, role=role, content=content, action=action, user_id=asker,
                                  created_at=now - timedelta(minutes=ago)))
        # Device evidence as the Wazuh template stores it for the compromised laptop (no Wazuh behind the demo).
        boat = (await db.execute(select(CaseAsset).where(CaseAsset.case_id == main, CaseAsset.name == "SHRIMP-BOAT-01"))).scalars().first()
        if boat:
            db.add(DeviceEvidence(
                tenant_id=tid, case_id=main, asset_id=boat.id, tool="Wazuh", status="ok", trigger="triage",
                detail="as the agent last reported it; Wazuh does not say here whether the agent is connected now",
                device={"id": "012", "hostname": "SHRIMP-BOAT-01", "os": "windows", "os_version": "Microsoft Windows 11 Pro 10.0.26100",
                        "last_seen": None, "user": None, "ip": "192.0.2.45", "serial": None, "healthy": None, "online": None},
                queries=["agent record", "open vulnerabilities", "network ports", "running processes", "local users"],
                sections=[
                    {"title": "Open vulnerabilities", "truncated": True, "rows": [
                        {"id": cve, "severity": sev, "base": score, "name": pkg, "version": ver, "condition": cond,
                         "published_at": day(pub, "00:00"), "detected_at": day(3, "04:10")}
                        for cve, sev, score, pkg, ver, cond, pub in (
                            ("CVE-2026-21004", "Critical", 9.8, "Microsoft Office", "16.0.17928", "Package less than 16.0.18129", 40),
                            ("CVE-2026-30117", "High", 8.8, "Google Chrome", "141.0.7390.54", "Package less than 142.0.7444.60", 21),
                            ("CVE-2026-18840", "High", 7.8, "7-Zip", "24.08", "Package less than 25.01", 63),
                            ("CVE-2026-27731", "Medium", 6.5, "OpenVPN", "2.6.12", "Package less than 2.6.15", 30))]},
                    {"title": "Network ports", "truncated": False, "rows": [
                        {"transport": t, "state": st, "source_ip": sip, "source_port": sp, "destination_ip": dip, "destination_port": dp,
                         "name": proc, "pid": pid}
                        for t, st, sip, sp, dip, dp, proc, pid in (
                            ("tcp", "established", "192.0.2.45", 50122, "203.0.113.77", 443, "updater.exe", 6120),
                            ("tcp", "listening", "0.0.0.0", 3389, "0.0.0.0", 0, "svchost.exe", 1188),  # nosec B104 - sample data shown in the demo, nothing binds
                            ("tcp", "listening", "0.0.0.0", 445, "0.0.0.0", 0, "System", 4))]},  # nosec B104 - sample data, as the line above
                    {"title": "Running processes", "truncated": False, "rows": [
                        {"start": day(2, hm), "process_pid": pid, "name": name, "command_line": cmd, "args": None, "process_parent_pid": ppid}
                        for hm, pid, name, cmd, ppid in (
                            ("22:47", 6120, "updater.exe", "C:\\Users\\capt.bubba\\AppData\\Roaming\\updater.exe -s", 5544),
                            ("22:46", 5544, "powershell.exe", "powershell.exe -NoP -W Hidden -enc SQBFAFgA...", 4980),
                            ("22:44", 4980, "WINWORD.EXE", "\"C:\\Program Files\\Microsoft Office\\WINWORD.EXE\" insurance-renewal.docm", 1340))]},
                    {"title": "Local users", "truncated": False, "rows": [
                        {"name": n, "id": uid, "groups": g, "shell": None, "home": h, "login_status": ls,
                         "user_password_status": "active", "last_change": day(ch, "00:00")}
                        for n, uid, g, h, ls, ch in (
                            ("capt.bubba", "1001", "Users", "C:\\Users\\capt.bubba", True, 2),
                            ("Administrator", "500", "Administrators", "C:\\Users\\Administrator", False, 190))]}]))
        global COPILOT_CASE
        COPILOT_CASE = main
        await db.commit()


async def _verify_fixture() -> dict:
    """The public "was this you?" page reads one question; there's no live workflow wait in the demo."""
    return {"state": "open", "organization": ORG, "message": "Impossible travel: sign-in from Lagos, NG (reported by okta). Was this you?",
            "buttons": ["It was me", "It wasn't me"], "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()}


async def capture(c: httpx.AsyncClient, case_ids: list[int]) -> dict:
    static = ["/users/me", "/users/", "/users/mentionable", "/cases/", "/cases/tags", "/alerts/", "/iocs/", "/artifacts/",
              "/stats/", "/playbooks/", "/playbooks/marketplace", "/workflows/", "/workflows/templates", "/workflow-runs/",
              "/notifications/", "/notifications/unread-count", "/tenants/", "/tenants/sla-policies", "/artifact-types/",
              "/ai/info", "/enrichment/config", "/audit-logs", "/audit-logs/facets", "/tenants/current/report-branding",
              "/tenants/current/security", "/tenants/current/guests", "/openapi.json",
              "/suppressions/", "/secrets/", "/ticketing/connection", "/ticketing/status", "/containment/policy", "/containment/actions",
              "/portfolio/", "/stats/team-insights", "/stats/analyst-workload", "/reports/", "/reports/widgets",
              "/ai/profile", "/cases/checklists", "/copilot/tools", "/device-evidence/settings",
              "/alert-pretriage/settings", "/alert-pretriage/ignored-indicators", "/ignored-lists/",
              "/alerts/dashboard"]  # workload: default range (this week)
    per_case = ["/cases/{id}", "/artifacts/case/{id}", "/cases/{id}/tasks", "/cases/{id}/events", "/cases/{id}/events/techniques",
                "/cases/{id}/assets",
                "/cases/{id}/attachments", "/cases/{id}/follow", "/cases/{id}/report", "/audit-logs/case/{id}",
                "/cases/{id}/report/charts/lifecycle.svg", "/cases/{id}/report/charts/timeline.svg", "/cases/{id}/ticket",
                "/device-evidence/cases/{id}"]
    out = {}
    paths = static + [p.format(id=i) for i in case_ids for p in per_case] + ["/copilot/sessions/general"]
    if COPILOT_CASE:
        paths.append(f"/copilot/sessions/{COPILOT_CASE}")
    for wf in (await c.get("/api/v1/workflows/")).json():
        paths.append(f"/workflows/{wf['id']}")
    for pb in (await c.get("/api/v1/playbooks/")).json():
        paths.append(f"/playbooks/{pb['id']}")
    for t in (await c.get("/api/v1/portfolio/")).json()["tenants"]:
        paths.append(f"/portfolio/{t['id']}/digest")
    # Reports: one report from the leadership template, and the data of every widget (by widget type) for the last
    # 30 days, which is how the demo answers POST /reports/data (frontend/src/demo/mock.ts).
    made = await c.post("/api/v1/reports/", json={"name": "Leadership report", "template": "leadership",
                                                  "period": "last_30_days"})
    if made.status_code == 201:
        paths.append(f"/reports/{made.json()['id']}")
    today = datetime.now(timezone.utc).date()
    types = [w["type"] for w in (await c.get("/api/v1/reports/widgets")).json()["widgets"]]
    data = await c.post("/api/v1/reports/data", json={"widgets": [{"id": t, "type": t} for t in types],
                                                      "start": (today - timedelta(days=29)).isoformat(), "end": today.isoformat()})
    if data.status_code == 200:
        out["/reports/data"] = data.json()
    for path in paths:
        r = await c.get("/api/v1" + path)
        if r.status_code == 200:
            ctype = r.headers.get("content-type", "")
            out[path] = r.json() if "json" in ctype else r.text
    out["/user-verification/demo"] = await _verify_fixture()
    return out


async def main() -> None:
    with contextlib.redirect_stdout(sys.stderr):  # seed helpers print progress; stdout carries only the JSON
        tid, token = await setup()
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://demo",
                                     headers={"Authorization": f"Bearer {token}"}) as c:
            case_ids = await story(c, tid)
            fixtures = await capture(c, case_ids)
    json.dump({"captured_at": datetime.now(timezone.utc).isoformat(), "responses": fixtures}, sys.stdout,
              ensure_ascii=False, separators=(",", ":"))


if __name__ == "__main__":
    asyncio.run(main())
