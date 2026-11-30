"""Security briefs actions: create a case from a brief, share a brief to Slack. No network: Slack is stubbed."""
import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.api.v1 import briefs as api
from app.core.config import settings
from app.db.session import AsyncSessionLocal
from app.models.artifact import Artifact
from app.models.audit_log import AuditLog
from app.models.brief import BriefAI, BriefCase, BriefShare
from app.models.case import Case, TimelineEvent
from app.models.case_artifact import CaseArtifact
from app.models.case_triage import CaseTriageResult
from app.models.slack_integration import SlackIntegration
from app.models.tenant import Tenant
from app.services import briefs
from app.services.slack_service import SlackError
from app.utils.crypto import encrypt
from tests.briefs_fixtures import cleanup_sources, make_item, make_org, make_source
from tests.guest_fixtures import client, run

API = "/api/v1/briefs"
HOSTILE = "**bold** <script>alert(1)</script> [x](javascript:alert(1)) ``` # h1 <!channel> <https://evil.example|click>"
HASH = "ef" * 32


@pytest.fixture
def side_effects(monkeypatch):
    """The two things case creation fires after commit; recorded instead of reaching the broker."""
    calls = {"triage": [], "events": []}
    monkeypatch.setattr(api.run_case_triage_task, "delay", lambda tid: calls["triage"].append(tid))
    monkeypatch.setattr(api, "emit_event", lambda tenant_id, name, **kw: calls["events"].append((tenant_id, name, kw)))
    return calls


@pytest.fixture
def slack(monkeypatch):
    calls = []

    async def fake(token, method, **kw):
        calls.append({"token": token, "method": method, **kw})
        if calls[-1].get("channel") == "C-BROKEN":
            raise SlackError("chat.postMessage: channel_not_found secret-detail", code="channel_not_found")
        return {"ok": True, "ts": "1.1"}
    monkeypatch.setattr(api, "slack_call", fake)
    return calls


def _ai(item, tenant, **kw):
    return BriefAI(item_id=item.id, tenant_id=tenant.id, status="ready", what_happened="Attackers `got` in.",
                   why_it_matters="It <b>matters</b>.", lessons=["Patch *now*", "Rotate keys"], model="ollama/llama3", **kw)


def test_case_description_is_inert():
    async def body(ids):
        async with AsyncSessionLocal() as db:
            t, _, _ = await make_org(db, ids, roles=())
            src = await make_source(db, ids, t, name="Vendor [blog](javascript:x) <b>")
            item = await make_item(db, src, "a", title=HOSTILE, summary=f"line one\n\n```\n# not a heading {HOSTILE}")
            item.url = "https://articles.example.test/a?x=`1`"
            text = briefs.case_description(item, src.name, _ai(item, t))
        lines = text.split("\n")
        # our own header line carries the source name without Markdown/HTML control characters
        assert lines[0] == f"From a security brief: Vendor blogjavascript:x b, {item.published_at:%Y-%m-%d}"
        # plain labelled lines (descriptions are shown as text): no backticks, one line per field
        assert lines[1] == "" and "```" not in text
        inside = lines[2:]
        assert all("`" not in ln for ln in inside)
        assert inside[0] == "Title: " + HOSTILE.replace("`", "'")
        assert inside[1] == "Original: https://articles.example.test/a?x='1'"
        assert "AI-written brief (ollama/llama3)" in inside and "What happened: Attackers 'got' in." in inside
        assert "Why it matters: It <b>matters</b>." in inside and "- Patch *now*" in inside
        # the summary is flattened to one line, so it cannot start its own block either
        assert inside[-2] == "Source summary:" and inside[-1].startswith("line one ''' # not a heading")
        # no AI brief (or a failed one): just the source text
        item.summary = ""
        plain = briefs.case_description(item, "Feed", BriefAI(status="failed"))
        assert "AI-written" not in plain and "Source summary" not in plain and "`" not in plain
    run(body)


def test_case_artifacts_order_dedupe_and_cap():
    from app.models.brief import BriefItem
    item = BriefItem(cves=["CVE-2026-1", "CVE-2026-1", "CVE-2026-2"],
                     indicators=[{"type": "ip", "value": "203.0.113.9"}, {"type": "ip", "value": "203.0.113.9"},
                                 {"type": "domain", "value": ""}, {"value": "odd"}]
                     + [{"type": "domain", "value": f"h{n}.example.net"} for n in range(40)])
    got = briefs.case_artifacts(item)
    assert got[:4] == [("other", "CVE-2026-1"), ("other", "CVE-2026-2"), ("ip", "203.0.113.9"), ("other", "odd")]
    assert len(got) == briefs.CASE_ARTIFACTS_MAX == 25
    assert briefs.case_artifacts(BriefItem(cves=None, indicators=None)) == []


def test_create_case_from_brief(side_effects, monkeypatch):
    async def body(ids):
        try:
            async with AsyncSessionLocal() as db:
                t, h, users = await make_org(db, ids)
                other, oh, _ = await make_org(db, ids, roles=("admin",))
                off, offh, _ = await make_org(db, ids, enabled=False, roles=("admin",))
                shared = await make_source(db, ids, None, name="Shared feed", kind="incident")
                private = await make_source(db, ids, other, name="Theirs")
                item = await make_item(db, shared, "a", title=HOSTILE, summary="Stolen VPN credentials.",
                                       cves=["CVE-2026-4141"], indicators=[
                                           {"type": "ip", "value": "203.0.113.50"}, {"type": "domain", "value": "bad.example.net"},
                                           {"type": "url", "value": "http://bad.example.net/a"}, {"type": "file_hash", "value": HASH},
                                           {"type": "email", "value": "x@bad.example.net"}, {"type": "mutex", "value": "Global\\\\m"}])
                bare = await make_item(db, shared, "b", title="x" * 300, indicators=None)
                theirs = await make_item(db, private, "p")
                db.add(_ai(item, t))
                await db.commit()

            async with client() as cl:
                assert (await cl.post(f"{API}/{item.id}/case", headers=h["viewer"])).status_code == 403
                assert (await cl.post(f"{API}/{theirs.id}/case", headers=h["analyst"])).status_code == 404
                assert (await cl.post(f"{API}/99999999/case", headers=h["analyst"])).status_code == 404
                assert (await cl.post(f"{API}/{item.id}/case", headers=offh["admin"])).status_code == 404  # briefs off
                for bad in ({"severity": "apocalyptic"}, {"title": "t" * 501}):
                    assert (await cl.post(f"{API}/{item.id}/case", headers=h["analyst"], json=bad)).status_code == 422
                assert side_effects == {"triage": [], "events": []}

                # defaults: the item's title, medium, owner = the caller
                r = await cl.post(f"{API}/{item.id}/case", headers=h["analyst"])
                assert r.status_code == 201, r.text
                first = r.json()
                ids.cases.append(first["case_id"])
                assert first["artifacts_added"] == 7
                # with a title and severity; a second case from the same brief is allowed
                r = await cl.post(f"{API}/{item.id}/case", headers=h["admin"], json={"title": "  VPN creds  ", "severity": "high"})
                assert r.status_code == 201
                second = r.json()["case_id"]
                ids.cases.append(second)
                r = await cl.post(f"{API}/{bare.id}/case", headers=h["analyst"], json={})
                ids.cases.append(r.json()["case_id"])
                assert r.json()["artifacts_added"] == 0
                # the other organization makes its own case from the shared item
                r = await cl.post(f"{API}/{item.id}/case", headers=oh["admin"], json={"title": "OTHER ORG CASE"})
                ids.cases.append(r.json()["case_id"])

                # the list links each organization's own cases only
                mine = {i["id"]: i for i in (await cl.get(API + "/", headers=h["viewer"])).json()}
                assert mine[item.id]["cases"] == [{"id": first["case_id"], "title": HOSTILE, "status": "new"},
                                                  {"id": second, "title": "VPN creds", "status": "new"}]
                assert [c["title"] for c in mine[bare.id]["cases"]] == ["x" * 300]
                assert "OTHER ORG CASE" not in json.dumps(mine)
                yours = {i["id"]: i for i in (await cl.get(API + "/", headers=oh["admin"])).json()}
                assert [c["title"] for c in yours[item.id]["cases"]] == ["OTHER ORG CASE"] and yours[theirs.id]["cases"] == []
                # the indicators copied into its own cases do not make the brief "match our observables" ...
                assert mine[item.id]["matches"] == []
                assert item.id not in [i["id"] for i in (await cl.get(API + "/", headers=h["viewer"], params={"matched": "true"})).json()]
                assert (await cl.get(API + "/unread-count", headers=h["viewer"])).json()["matched_unread"] == 0
                # ... but the same value on an unrelated case does, listing that case only
                r = await cl.post("/api/v1/cases/", headers=h["analyst"], json={"title": "Earlier intrusion"})
                assert r.status_code in (200, 201), r.text
                elsewhere = r.json()["id"]
                ids.cases.append(elsewhere)
                r = await cl.post("/api/v1/artifacts/", headers=h["analyst"],
                                  json={"case_id": elsewhere, "value": "203.0.113.50", "artifact_type": "ip"})
                assert r.status_code in (200, 201), r.text
                hit = {i["id"]: i for i in (await cl.get(API + "/", headers=h["viewer"], params={"matched": "true"})).json()}
                assert [(m["value"], [c["id"] for c in m["cases"]]) for m in hit[item.id]["matches"]] == [("203.0.113.50", [elsewhere])]
                assert (await cl.get(API + "/unread-count", headers=h["viewer"])).json()["matched_unread"] == 1
                # the same path as POST /cases/: the case is a normal case of this tenant
                r = await cl.get(f"/api/v1/cases/{first['case_id']}", headers=h["viewer"])
                assert r.status_code == 200 and r.json()["source"] == "brief" and r.json()["tags"] == ["brief", "incident"]
                assert (await cl.get(f"/api/v1/cases/{first['case_id']}", headers=oh["admin"])).status_code == 404

            async with AsyncSessionLocal() as db:
                case = await db.get(Case, first["case_id"])
                assert (case.title, case.severity.value, case.status.value, case.tenant_id, case.owner_id) == (
                    HOSTILE, "medium", "new", t.id, users["analyst"].id)
                d = case.description
                assert d.startswith(f"From a security brief: Shared feed, {item.published_at:%Y-%m-%d}\n\nTitle: ")
                assert "`" not in d  # the hostile title's own ``` is neutralised
                assert "What happened: Attackers 'got' in." in d and "Source summary:\nStolen VPN credentials." in d
                high = await db.get(Case, second)
                assert (high.title, high.severity.value, high.owner_id) == ("VPN creds", "high", users["admin"].id)
                # artifacts: CVE as "other", each indicator with its own type, unknown types as "other"
                arts = (await db.execute(
                    select(Artifact.value, Artifact.artifact_type, Artifact.description, Artifact.tenant_id)
                    .join(CaseArtifact, CaseArtifact.artifact_id == Artifact.id)
                    .where(CaseArtifact.case_id == first["case_id"]).order_by(CaseArtifact.id))).all()
                assert [(v, at.value) for v, at, _, _ in arts] == [
                    ("CVE-2026-4141", "other"), ("203.0.113.50", "ip"), ("bad.example.net", "domain"),
                    ("http://bad.example.net/a", "url"), (HASH, "file_hash"), ("x@bad.example.net", "email"),
                    ("Global\\\\m", "other")]
                assert {(desc, tid) for _, _, desc, tid in arts} == {("From brief: Shared feed", t.id)}
                # the second case reuses the same artifacts (linked, not duplicated)
                assert len((await db.execute(select(CaseArtifact).where(CaseArtifact.case_id == second))).all()) == 7
                assert len((await db.execute(select(Artifact).where(Artifact.tenant_id == t.id))).all()) == 7
                notes = (await db.execute(select(TimelineEvent.content).where(
                    TimelineEvent.case_id == first["case_id"], TimelineEvent.event_type == "artifact_added"))).scalars().all()
                assert len(notes) == 7 and all(n.endswith("From a security brief") for n in notes)
                # audit, triage row, event: what POST /cases/ does
                assert len((await db.execute(select(AuditLog).where(
                    AuditLog.entity_type == "case", AuditLog.entity_id == first["case_id"], AuditLog.action == "create",
                    AuditLog.user_id == users["analyst"].id))).all()) == 1
                triage = (await db.execute(select(CaseTriageResult.id).where(
                    CaseTriageResult.case_id == first["case_id"]))).scalars().all()
                assert len(triage) == 1 and triage[0] in side_effects["triage"]
                assert (t.id, "case.created", {"case_id": first["case_id"]}) in side_effects["events"]
                # four cases came from briefs (triage + event each); the "Earlier intrusion" case adds one triage
                assert len(side_effects["events"]) == 4 and len(side_effects["triage"]) == 5
                links = (await db.execute(select(BriefCase.case_id, BriefCase.created_by).where(
                    BriefCase.tenant_id == t.id, BriefCase.item_id == item.id).order_by(BriefCase.case_id))).all()
                assert links == [(first["case_id"], users["analyst"].id), (second, users["admin"].id)]

            # one artifact that cannot be added does not lose the case or the other artifacts
            real = api.case_service.add_artifact_to_case

            async def flaky(db, *, value, **kw):
                if value == "bad.example.net":
                    raise RuntimeError("boom")
                return await real(db, value=value, **kw)
            monkeypatch.setattr(api.case_service, "add_artifact_to_case", flaky)
            async with client() as cl:
                r = await cl.post(f"{API}/{item.id}/case", headers=h["analyst"], json={"title": "partial"})
                assert r.status_code == 201 and r.json()["artifacts_added"] == 6
                ids.cases.append(r.json()["case_id"])
            async with AsyncSessionLocal() as db:
                assert (await db.get(Case, r.json()["case_id"])).title == "partial"
                assert len((await db.execute(select(CaseArtifact).where(CaseArtifact.case_id == r.json()["case_id"]))).all()) == 6
        finally:
            await cleanup_sources(ids)
    run(body)


def test_slack_share_message():
    from app.models.brief import BriefItem
    from datetime import datetime, timezone
    at = datetime(2026, 11, 20, tzinfo=timezone.utc)
    item = BriefItem(id=1, title=HOSTILE, summary="& " * 2000 + HOSTILE, url="https://news.example.test/a?b=1&c=2",
                     kind="incident", cves=[f"CVE-2026-{n:04d}" for n in range(15)], published_at=at)
    ai = BriefAI(status="ready", what_happened="<!here> " + "&" * 1200, why_it_matters="<@U123> " + "&" * 600,
                 lessons=["<https://evil.example|click> " + "&" * 300] * 9, model="m")
    text, blocks = briefs.slack_share(item, "Feed <!everyone>", ai, ["203.0.113.7", "a`b<c>"] + [f"v{n}" for n in range(20)],
                                      "Eve <!channel>", "ping <!channel> <@U999> <https://evil.example|here>")
    raw = json.dumps(blocks) + text
    # nothing interpolated can ping, mention or link: every < and > we did not write is escaped
    for bad in ("<!channel>", "<!here>", "<!everyone>", "<@U", "<https://evil", "<script>"):
        assert bad not in raw, bad
    assert "&lt;!channel&gt;" in raw and "&lt;https://evil.example|click&gt;" in raw
    # the only real links: the original (http(s), escaped &) and the Briefs page
    assert blocks[0]["text"]["text"].startswith("*<https://news.example.test/a?b=1&c=2|**bold** &lt;script&gt;")
    assert "Feed &lt;!everyone&gt;  ·  2026-11-20  ·  incident" in blocks[0]["text"]["text"]
    assert blocks[1]["elements"][0]["text"].count("CVE-") == 10
    assert blocks[2]["text"]["text"].startswith("*AI-written brief*\n*What happened*\n&lt;!here&gt;")
    assert blocks[3]["text"]["text"].startswith("*Lessons learned*\n• ") and blocks[3]["text"]["text"].count("•") == 5
    m = blocks[4]["text"]["text"]
    assert m.startswith("*Matches our observables:* 203.0.113.7, a'b&lt;c&gt;, v0") and "v7" in m and "v8" not in m  # 10 values
    assert blocks[5]["text"]["text"].startswith("*Note:* ping &lt;!channel&gt;")
    base = settings.FRONTEND_URL.rstrip("/")
    assert blocks[-1]["elements"][0]["text"] == f"Shared from sochub by Eve &lt;!channel&gt;  ·  <{base}/briefs|Open Briefs>"
    # Slack's limits: 3,000 characters per section text, and no entity cut in half at the end
    for b in blocks:
        for t in [b.get("text", {}).get("text", "")] + [e["text"] for e in b.get("elements", [])]:
            assert len(t) <= 3000, len(t)
    assert text.startswith("Security brief: **bold** &lt;script&gt;") and len(text) < 3000

    # no AI brief: the source summary, cut; an unsafe or non-http link is not a link; no FRONTEND_URL, no page link
    item.url = "https://news.example.test/a|b>"
    _, blocks = briefs.slack_share(item, "Feed", None, [], "Eve", None)
    assert blocks[0]["text"]["text"].startswith("*" + "**bold**") and "<https://news" not in json.dumps(blocks)
    summary = blocks[2]["text"]["text"]
    assert summary.startswith("&amp; &amp; ") and len(summary) <= 2900 and summary.endswith("…") and not summary.endswith("&…")
    assert [b["type"] for b in blocks] == ["section", "context", "section", "context"]
    item.title, item.url, item.cves, item.summary = "plain", "javascript:alert(1)", [], ""
    _, blocks = briefs.slack_share(item, "Feed", BriefAI(status="failed"), [], "Eve", "  ")
    assert [b["type"] for b in blocks] == ["section", "context"] and "javascript" not in json.dumps(blocks)


def test_slack_share_has_no_page_link_without_frontend_url(monkeypatch):
    from app.models.brief import BriefItem
    from datetime import datetime, timezone
    monkeypatch.setattr(settings, "FRONTEND_URL", "")
    item = BriefItem(id=1, title="t", summary="s", url=None, kind="news", cves=[], published_at=datetime.now(timezone.utc))
    _, blocks = briefs.slack_share(item, "Feed", None, [], "Eve", None)
    assert blocks[-1]["elements"][0]["text"] == "Shared from sochub by Eve"


def test_share_to_slack(slack):
    async def body(ids):
        try:
            async with AsyncSessionLocal() as db:
                t, h, users = await make_org(db, ids)
                other, oh, _ = await make_org(db, ids, roles=("admin",))
                off, offh, _ = await make_org(db, ids, enabled=False, roles=("admin",))
                users["analyst"].full_name = "Ana <!channel>"
                db.add(users["analyst"])
                shared = await make_source(db, ids, None, name="Shared feed")
                private = await make_source(db, ids, other, name="Theirs")
                item = await make_item(db, shared, "a", title="Breach <!channel>", summary="What the feed said.",
                                       age=timedelta(hours=1), cves=["CVE-2026-5151"])
                quiet = await make_item(db, shared, "b", age=timedelta(hours=2))
                theirs = await make_item(db, private, "p")
                db.add(_ai(item, t))
                db.add(Artifact(tenant_id=t.id, value="cve-2026-5151"))  # an observable: the brief matches
                await db.commit()

            url = f"{API}/{item.id}/share/slack"
            async with client() as cl:
                assert (await cl.post(url, headers=h["viewer"])).status_code == 403
                assert (await cl.post(f"{API}/{theirs.id}/share/slack", headers=h["analyst"])).status_code == 404
                assert (await cl.post(url, headers=offh["admin"])).status_code == 404  # briefs off
                assert (await cl.post(url, headers=h["analyst"], json={"note": "n" * 501})).status_code == 422
                # Slack not connected, then connected without a default channel: 409, each saying what to do
                assert (await cl.get(API + "/slack", headers=h["viewer"])).status_code == 403
                assert (await cl.get(API + "/slack", headers=offh["admin"])).status_code == 404
                assert (await cl.get(API + "/slack", headers=h["analyst"])).json() == {"connected": False, "channel": None}
                r = await cl.post(url, headers=h["analyst"])
                assert r.status_code == 409 and "not connected" in r.json()["detail"]
                async with AsyncSessionLocal() as db:
                    db.add(SlackIntegration(tenant_id=t.id, team_id="TX", bot_token_enc=encrypt("xoxb-test"),
                                            signing_secret_enc=encrypt("y"), alert_channel="CALERT"))
                    await db.commit()
                assert (await cl.get(API + "/slack", headers=h["analyst"])).json() == {"connected": True, "channel": None}
                r = await cl.post(url, headers=h["analyst"])
                assert r.status_code == 409 and "default Slack channel" in r.json()["detail"]
                assert slack == []

                # Slack refuses: 502 with the error code only, nothing recorded
                async with AsyncSessionLocal() as db:
                    integ = (await db.execute(select(SlackIntegration).where(SlackIntegration.tenant_id == t.id))).scalars().one()
                    integ.default_channel = "C-BROKEN"
                    await db.commit()
                r = await cl.post(url, headers=h["analyst"])
                assert r.status_code == 502 and r.json()["detail"] == "Slack did not accept the message (channel_not_found)."
                assert "secret-detail" not in r.text
                async with AsyncSessionLocal() as db:
                    assert (await db.execute(select(BriefShare).where(BriefShare.tenant_id == t.id))).all() == []
                    integ = (await db.execute(select(SlackIntegration).where(SlackIntegration.tenant_id == t.id))).scalars().one()
                    integ.default_channel = "#soc"
                    await db.commit()
                assert (await cl.get(API + "/", headers=h["viewer"])).json()[0]["shared"] == {
                    "count": 0, "last_at": None, "channel": None}

                assert (await cl.get(API + "/slack", headers=h["analyst"])).json() == {"connected": True, "channel": "#soc"}
                slack.clear()
                r = await cl.post(url, headers=h["analyst"], json={"note": "look <@U1>"})
                assert r.status_code == 200 and r.json() == {"channel": "#soc"}
                assert len(slack) == 1  # ONE message
                call = slack[0]
                assert (call["method"], call["channel"], call["token"], call["unfurl_links"]) == (
                    "chat.postMessage", "#soc", "xoxb-test", False)
                raw = json.dumps(call["blocks"]) + call["text"]
                assert "<!channel>" not in raw and "<@U1>" not in raw
                assert "Breach &lt;!channel&gt;" in raw and "Shared from sochub by Ana &lt;!channel&gt;" in raw
                assert "*AI-written brief*" in raw and "look &lt;@U1&gt;" in raw and "CVE-2026-5151" in raw
                assert "*Matches our observables:* CVE-2026-5151" in raw
                assert "What the feed said." not in raw  # the AI brief stands in for the summary

                # sharing again is allowed; the list says how often and when
                assert (await cl.post(url, headers=h["admin"])).status_code == 200
                # with correlation off the match line is left out
                async with AsyncSessionLocal() as db:
                    (await db.get(Tenant, t.id)).briefs_correlate = False
                    await db.commit()
                assert (await cl.post(f"{API}/{quiet.id}/share/slack", headers=h["admin"])).status_code == 200
                assert (await cl.post(url, headers=h["admin"])).status_code == 200
                assert "Matches our observables" not in json.dumps(slack[-1]["blocks"])
                rows = {i["id"]: i for i in (await cl.get(API + "/", headers=h["viewer"])).json()}
                assert rows[item.id]["shared"]["count"] == 3 and rows[item.id]["shared"]["channel"] == "#soc"
                assert rows[item.id]["shared"]["last_at"] and rows[quiet.id]["shared"]["count"] == 1
                # another organization does not see these shares
                yours = {i["id"]: i for i in (await cl.get(API + "/", headers=oh["admin"])).json()}
                assert yours[item.id]["shared"]["count"] == 0

            async with AsyncSessionLocal() as db:
                shares = (await db.execute(select(BriefShare.user_id, BriefShare.channel).where(
                    BriefShare.tenant_id == t.id, BriefShare.item_id == item.id).order_by(BriefShare.id))).all()
                assert shares == [(users["analyst"].id, "#soc"), (users["admin"].id, "#soc"), (users["admin"].id, "#soc")]
                audit = (await db.execute(select(AuditLog).where(
                    AuditLog.tenant_id == t.id, AuditLog.action == "brief.shared_to_slack").order_by(AuditLog.id))).scalars().all()
                assert len(audit) == 4 and audit[0].user_id == users["analyst"].id
                assert (audit[0].entity_type, audit[0].entity_id, audit[0].changes["channel"]) == ("brief_item", item.id, "#soc")
        finally:
            async with AsyncSessionLocal() as db:
                from sqlalchemy import delete
                await db.execute(delete(Artifact).where(Artifact.tenant_id.in_(ids.tenants or [-1]), Artifact.value == "cve-2026-5151"))
                await db.commit()
            await cleanup_sources(ids)
    run(body)
