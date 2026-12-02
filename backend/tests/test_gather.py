"""Automatic evidence gathering (app.services.gather): what it finds, that it stays inside the organization, that
it only queues enrichment through the existing hook, and that the budget is reported."""
import asyncio
import secrets

from sqlalchemy import delete

import app.db.base  # noqa: F401  (register all models)
from app.db.session import AsyncSessionLocal, engine
from app.models.artifact import Artifact, ArtifactType
from app.models.case import Alert, Case, CaseStatus
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.enrichment_result import EnrichmentResult
from app.models.tenant import Tenant
from app.services import gather as g

IP, OTHER_IP = "203.0.113.77", "198.51.100.9"


async def _scenario(monkeypatch):
    h = secrets.token_hex(3)
    queued = []
    monkeypatch.setattr(g.hooks, "enqueue", lambda *a, **k: queued.append(a))
    async with AsyncSessionLocal() as db:
        tenants = [Tenant(name="gather", slug=f"gather-{h}-{i}") for i in range(2)]
        db.add_all(tenants)
        await db.flush()
        mine, other = tenants[0].id, tenants[1].id
        cases = {k: Case(tenant_id=t, title=title, status=CaseStatus.OPEN) for k, (t, title) in {
            "current": (mine, "Outbound traffic to a rare address"), "related": (mine, "Earlier beacon"),
            "foreign": (other, "Their case with the same address")}.items()}
        db.add_all(cases.values())
        await db.flush()
        ids = {k: c.id for k, c in cases.items()}
        try:
            for tenant, value, on in ((mine, IP, ("current", "related")), (mine, OTHER_IP, ("current",)), (other, IP, ("foreign",))):
                a = Artifact(tenant_id=tenant, artifact_type=ArtifactType.IP, value=value)
                db.add(a)
                await db.flush()
                db.add_all([CaseArtifact(case_id=ids[k], artifact_id=a.id) for k in on])
            db.add_all([
                EnrichmentResult(tenant_id=mine, indicator_type="ip", indicator_value=IP, source="abuseipdb",
                                 status="ok", verdict="malicious", score="92"),
                EnrichmentResult(tenant_id=other, indicator_type="ip", indicator_value=OTHER_IP, source="abuseipdb",
                                 status="ok", verdict="malicious", score="99"),
                Alert(tenant_id=mine, source="IDS", external_id=f"g-{h}-1", title="Beacon", payload={"dst": IP}),
                Alert(tenant_id=other, source="IDS", external_id=f"g-{h}-2", title="Beacon", payload={"dst": IP}),
                CaseAsset(case_id=ids["current"], tenant_id=mine, name="WS-12"),
                CaseAsset(case_id=ids["related"], tenant_id=mine, name="ws-12"),
                CaseAsset(case_id=ids["foreign"], tenant_id=other, name="WS-12"),
            ])
            await db.commit()
            queued.clear()  # creating the artifacts queued their own first lookup, as always

            got = await g.gather(db, mine, ids["current"])
            assert got["enrichment"]["found"] == [{"value": IP, "source": "abuseipdb", "verdict": "malicious", "score": "92"}]
            assert "1 lookup(s) queued" in got["enrichment"]["note"]
            assert [(q[0], q[2]) for q in queued] == [(mine, OTHER_IP)]  # only the one never looked up, own organization
            assert [(r["case_id"], r["shares"]) for r in got["related cases"]["found"]] == [(ids["related"], [IP])]
            assert [a["title"] for a in got["alerts"]["found"]] == ["Beacon"] and len(got["alerts"]["found"]) == 1
            assert [(r["asset"], r["case_id"]) for r in got["asset history"]["found"]] == [("ws-12", ids["related"])]
            assert "off for this organization" in got["security briefs"]["note"] and got["not_checked"] == []
            text = g.format_gathered(got)
            assert f"{IP}: malicious per abuseipdb, score 92" in text and f"case #{ids['related']}" in text
            assert str(ids["foreign"]) not in text
            assert "related cases (1 found)" in g.looked_at(got)

            # the budget: one indicator, nothing queued, no time for any step
            queued.clear()
            small = await g.gather(db, mine, ids["current"], budget=g.Budget(indicators=1, seconds=-1), queue_enrichment=False)
            assert small["not_checked"] == ["1 older indicator(s)", *g.STEPS] and not queued
            assert "not checked (budget)" in g.format_gathered(small) and "Not checked:" in g.looked_at(small)
            # later chat turns read only
            await g.gather(db, mine, ids["current"], queue_enrichment=False)
            assert not queued
        finally:
            await db.rollback()
            tids = [mine, other]
            await db.execute(delete(CaseAsset).where(CaseAsset.tenant_id.in_(tids)))
            await db.execute(delete(CaseArtifact).where(CaseArtifact.case_id.in_(ids.values())))
            await db.execute(delete(Artifact).where(Artifact.tenant_id.in_(tids)))
            await db.execute(delete(Alert).where(Alert.tenant_id.in_(tids)))
            await db.execute(delete(EnrichmentResult).where(EnrichmentResult.tenant_id.in_(tids)))
            await db.execute(delete(Case).where(Case.tenant_id.in_(tids)))
            await db.execute(delete(Tenant).where(Tenant.id.in_(tids)))
            await db.commit()
    await engine.dispose()


def test_gather(monkeypatch):
    asyncio.run(_scenario(monkeypatch))
