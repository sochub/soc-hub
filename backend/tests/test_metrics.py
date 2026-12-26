"""GET /metrics: off by default, bearer token, values read from Redis/PostgreSQL, no case data, bounded on outages.

The test database is shared, so values are compared before and after seeding. Cleanup deletes only rows created here.
"""
import asyncio
import re
import secrets
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import redis.asyncio as aioredis
from kombu.transport.redis import Channel as RedisChannel
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api import metrics
from app.audit import middleware as mw
from app.core.config import settings
from app.db.session import AsyncSessionLocal, engine
from app.main import app
from app.models.case import Alert, Case, CaseStatus
from app.models.tenant import Tenant
from app.models.tenant_mailbox import TenantMailbox
from app.models.ticket_connection import TicketConnection
from app.models.workflow import Workflow, WorkflowRun

TOKEN = "metrics-test-token-0123456789-abcdef"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
AGE = "sochub_oldest_pending_alert_age_seconds"
SAMPLE = re.compile(
    r'sochub_queue_length\{queue="(celery|automation)"\} \d+'
    r'|sochub_tasks_unacked \d+'
    r'|sochub_cases_sla_breached\{type="(response|resolution)"\} \d+'
    r'|sochub_integration_errors\{kind="(mailbox|ticketing)"\} \d+'
    r'|sochub_workflow_runs\{status="(queued|running|waiting)"\} \d+'
    r'|sochub_alerts_pending\{severity="(critical|high|medium|low|info|other)"\} \d+'
    r'|sochub_oldest_pending_alert_age_seconds \d+(\.\d+)?'
    r'|sochub_metrics_source_up\{source="(redis|postgres)"\} [01]')


@pytest.fixture(autouse=True)
def _token(monkeypatch):
    monkeypatch.setattr(settings, "METRICS_TOKEN", TOKEN)


def run(fn):
    async def main():
        await engine.dispose()  # pooled connections belong to the previous test's event loop
        try:
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
                await fn(c)
        finally:
            await engine.dispose()
    asyncio.run(main())


async def scrape(c) -> dict:
    r = await c.get("/metrics", headers=AUTH)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "text/plain; version=0.0.4; charset=utf-8"
    return {name: float(value) for name, value in
            (line.rsplit(" ", 1) for line in r.text.splitlines() if not line.startswith("#"))}


class Seed:
    """Two organizations, one deactivated, each with the same alerts, runs, cases and integrations."""

    async def __aenter__(self):
        h = self.h = secrets.token_hex(4)
        now = datetime.now(timezone.utc)
        self.tenants = []
        async with AsyncSessionLocal() as db:
            for active, days in ((True, 4000), (False, 8000)):
                t = Tenant(name=f"CANARY-org-{h}", slug=f"canary-{h}-{active}".lower(), is_active=active)
                db.add(t)
                await db.flush()
                self.tenants.append(int(t.id))
                rows = [("critical", "pending", days), ("high", "pending", 1), ("high", "pending", 2),
                        ("high", "promoted", 9000), ("low", "dismissed", 9000), (f"CANARY-sev-{h}", "pending", 1)]
                db.add_all([Alert(tenant_id=t.id, source=f"CANARY-src-{h}", external_id=f"{h}-{i}", severity=sev,
                                  title=f"CANARY-title-{h}", payload={"ip": "203.0.113.77"}, status=status,
                                  created_at=now - timedelta(days=d)) for i, (sev, status, d) in enumerate(rows)])
                wf = Workflow(tenant_id=t.id, name=f"CANARY-wf-{h}", trigger_type="manual", graph={})
                db.add(wf)
                await db.flush()
                db.add_all([WorkflowRun(tenant_id=t.id, workflow_id=wf.id, workflow_version=1, graph_snapshot={},
                                        status=s) for s in ("queued", "running", "running", "waiting", "succeeded",
                                                            "failed", "cancelled")])
                # (status, response SLA missed, resolution SLA missed)
                cases = [(CaseStatus.NEW, True, False), (CaseStatus.PENDING, True, True),
                         (CaseStatus.OPEN, False, False), (CaseStatus.RESOLVED, True, True),
                         (CaseStatus.CLOSED, True, True)]
                db.add_all([Case(tenant_id=t.id, title=f"CANARY-case-{h}", status=s,
                                 sla_response_breach_notified_at=now if response else None,
                                 sla_resolution_breach_notified_at=now if resolution else None)
                            for s, response, resolution in cases])
                # failing, healthy, failing but switched off
                db.add_all([TenantMailbox(tenant_id=t.id, name=f"CANARY-box-{h}-{i}", host=f"canary-{h}.test",
                                          username="CANARY-user", password_enc="x", enabled=enabled, last_error=error)
                            for i, (enabled, error) in enumerate([(True, f"CANARY-err-{h}"), (True, None),
                                                                  (False, f"CANARY-err-{h}")])])
                db.add(TicketConnection(tenant_id=t.id, provider="jira", base_url=f"https://canary-{h}.test",
                                        credentials_enc="x", last_error=f"CANARY-err-{h}"))
            await db.commit()
        return self

    async def __aexit__(self, *_):
        async with AsyncSessionLocal() as db:
            for model in (WorkflowRun, Workflow, Alert, Case, TenantMailbox, TicketConnection):
                await db.execute(delete(model).where(model.tenant_id.in_(self.tenants)))
            await db.execute(delete(Tenant).where(Tenant.id.in_(self.tenants)))
            await db.commit()


@pytest.mark.parametrize("token", [None, ""])
def test_off_without_token(monkeypatch, token):
    monkeypatch.setattr(settings, "METRICS_TOKEN", token)

    async def body(c):
        for headers in ({}, AUTH, {"Authorization": "Bearer "}, {"Authorization": "Bearer None"}):
            r = await c.get("/metrics", headers=headers)
            assert r.status_code == 404 and r.json() == (await c.get("/no-such-path")).json()
    run(body)


@pytest.mark.parametrize("header", [None, "Bearer", "Bearer ", "Bearer wrong", f"Bearer {TOKEN}x", f"Basic {TOKEN}",
                                    TOKEN, "Bearer t\u00f6ken"])
def test_wrong_token_is_401(monkeypatch, header):
    async def never():
        raise AssertionError("must not query anything before the token is checked")
    monkeypatch.setattr(metrics, "_collect", never)

    async def body(c):
        r = await c.get("/metrics", headers={"Authorization": header.encode("latin-1")} if header else {})
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer" and "sochub_" not in r.text
        r = await c.get(f"/metrics?token={TOKEN}")  # never accepted from the URL: it would land in access logs
        assert r.status_code == 401
    run(body)


def test_database_values():
    async def body(c):
        before = await scrape(c)
        async with Seed():
            after = await scrape(c)
        added = {k: after[k] - before[k] for k in after if after[k] != before[k] and k != AGE}
        # The deactivated organization has the same rows and adds nothing.
        assert added == {'sochub_alerts_pending{severity="critical"}': 1, 'sochub_alerts_pending{severity="high"}': 2,
                         'sochub_alerts_pending{severity="other"}': 1, 'sochub_workflow_runs{status="queued"}': 1,
                         'sochub_workflow_runs{status="running"}': 2, 'sochub_workflow_runs{status="waiting"}': 1,
                         'sochub_cases_sla_breached{type="response"}': 2,
                         'sochub_cases_sla_breached{type="resolution"}': 1,
                         'sochub_integration_errors{kind="mailbox"}': 1,
                         'sochub_integration_errors{kind="ticketing"}': 1}
        assert 4000 * 86400 <= after[AGE] < 4000 * 86400 + 60
    run(body)


def test_queue_lengths_and_unacked(monkeypatch):
    assert metrics.QUEUES == ("celery", "automation")
    assert metrics.UNACKED_KEY == RedisChannel.unacked_key
    # Own list names: a worker running next to the tests must not pick these entries up.
    queues = tuple(f"test-metrics-{secrets.token_hex(4)}-{i}" for i in range(2))
    unacked = f"test-metrics-{secrets.token_hex(4)}-unacked"
    monkeypatch.setattr(metrics, "QUEUES", queues)
    monkeypatch.setattr(metrics, "UNACKED_KEY", unacked)

    async def body(c):
        r = aioredis.from_url(settings.REDIS_URL)
        try:
            await r.rpush(queues[0], "a", "b", "c")
            await r.hset(unacked, mapping={"tag-1": "x", "tag-2": "x"})
            got = await scrape(c)
        finally:
            await r.delete(*queues, unacked)
            await r.aclose()
        assert [got[f'sochub_queue_length{{queue="{q}"}}'] for q in queues] == [3, 0]
        assert got["sochub_tasks_unacked"] == 2
        assert got['sochub_metrics_source_up{source="redis"}'] == 1
    run(body)


def test_output_has_only_fixed_labels_and_no_case_data():
    async def body(c):
        async with Seed() as seed:
            text = (await c.get("/metrics", headers=AUTH)).text
        assert "CANARY" not in text and seed.h not in text and "203.0.113.77" not in text
        samples = [line for line in text.splitlines() if not line.startswith("#")]
        assert len(samples) == 19 and all(SAMPLE.fullmatch(line) for line in samples), text
        assert text.endswith("\n")
    run(body)


def test_scrapes_write_no_audit_rows(monkeypatch):
    written = []

    async def record(**fields):
        written.append(fields)
    monkeypatch.setattr(mw, "_insert", record)

    async def body(c):
        assert (await c.get("/metrics", headers=AUTH)).status_code == 200
        assert (await c.get("/metrics")).status_code == 401
        assert written == []
    run(body)


def assert_only(got: dict, up: str, down: str, missing: tuple):
    assert got[f'sochub_metrics_source_up{{source="{up}"}}'] == 1
    assert got[f'sochub_metrics_source_up{{source="{down}"}}'] == 0
    assert not [k for k in got if k.startswith(missing)]  # left out, not 0


REDIS_METRICS = ("sochub_queue_length", "sochub_tasks_unacked")
DB_METRICS = ("sochub_workflow_runs", "sochub_alerts_pending", AGE, "sochub_cases_sla_breached",
              "sochub_integration_errors")


def use_database(monkeypatch, port):
    eng = create_async_engine(f"postgresql+asyncpg://user:hunter2@127.0.0.1:{port}/x")
    monkeypatch.setattr(metrics, "AsyncSessionLocal", async_sessionmaker(eng, class_=AsyncSession))


def test_redis_unreachable(monkeypatch, caplog):
    monkeypatch.setattr(settings, "REDIS_URL", "redis://:hunter2@127.0.0.1:1/0")

    async def body(c):
        got = await scrape(c)
        assert_only(got, "postgres", "redis", REDIS_METRICS)
        assert len([k for k in got if k.startswith(DB_METRICS)]) == 14
    run(body)
    assert "metrics: redis unavailable" in caplog.text and "hunter2" not in caplog.text


def test_postgres_unreachable(monkeypatch, caplog):
    use_database(monkeypatch, 1)

    async def body(c):
        assert_only(await scrape(c), "redis", "postgres", DB_METRICS)
    run(body)
    assert "metrics: postgres unavailable" in caplog.text and "hunter2" not in caplog.text


@pytest.mark.parametrize("source", ["redis", "postgres"])
def test_silent_server_does_not_hang_the_scrape(monkeypatch, source):
    """The server accepts the connection and never answers (firewall drop, frozen host)."""
    monkeypatch.setattr(metrics, "COLLECT_TIMEOUT_SECONDS", 0.5)

    async def body(c):
        async def silent(reader, writer):
            await reader.read()
            writer.close()
        server = await asyncio.start_server(silent, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        if source == "redis":
            monkeypatch.setattr(settings, "REDIS_URL", f"redis://:x@127.0.0.1:{port}/0")
        else:
            use_database(monkeypatch, port)
        started = time.monotonic()
        got = await scrape(c)
        assert time.monotonic() - started < 1.5
        up, missing = ("postgres", REDIS_METRICS) if source == "redis" else ("redis", DB_METRICS)
        assert_only(got, up, source, missing)
        server.close()
    run(body)


def test_response_does_not_wait_for_cleanup(monkeypatch):
    """Closing a dead connection can hang too, so a cancelled query must not hold the response."""
    monkeypatch.setattr(metrics, "COLLECT_TIMEOUT_SECONDS", 0.2)

    async def stuck():
        try:
            await asyncio.sleep(30)
        finally:
            await asyncio.sleep(30)
    monkeypatch.setattr(metrics, "_collect_postgres", stuck)

    async def body(c):
        started = time.monotonic()
        assert_only(await scrape(c), "redis", "postgres", DB_METRICS)
        assert time.monotonic() - started < 1.5
    run(body)
