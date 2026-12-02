"""Similar closed cases (app.services.precedents): what counts as precedent, and that it never leaves the organization."""
import asyncio
import secrets
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, update

import app.db.base  # noqa: F401  (register all models)
from app.db.session import AsyncSessionLocal, engine
from app.models.artifact import Artifact, ArtifactType
from app.models.case import Case, CaseStatus
from app.models.case_artifact import CaseArtifact
from app.models.case_asset import CaseAsset
from app.models.case_task import CaseTask
from app.models.containment import ContainmentAction
from app.models.tenant import Tenant
from app.services.precedents import format_precedents, similar_closed_cases


async def _scenario():
    h = secrets.token_hex(3)
    async with AsyncSessionLocal() as db:
        tenants = [Tenant(name="prec", slug=f"prec-{h}-{i}") for i in range(2)]
        db.add_all(tenants)
        await db.flush()
        mine, other = tenants[0].id, tenants[1].id
        t0 = datetime.now(timezone.utc) - timedelta(days=3)

        def case(tenant, title, status=CaseStatus.CLOSED, outcome="false_positive", **kw):
            c = Case(tenant_id=tenant, title=title, status=status, outcome=outcome, **kw)
            db.add(c)
            return c
        current = case(mine, "Port scan from the server subnet", CaseStatus.OPEN, None, tags=["scan"])
        same_ip = case(mine, "IDS alert on the perimeter", closing_note="10.20.0.15 is the scanner",
                       detected_at=t0, contained_at=t0 + timedelta(minutes=45))
        same_words = case(mine, "Port scan seen on the server subnet at night", outcome="legitimate", tags=["scan"])
        still_open = case(mine, "Port scan from the server subnet again", CaseStatus.OPEN, None)
        no_outcome = case(mine, "Port scan from the server subnet, unclassified", outcome="unknown")
        unrelated = case(mine, "Phishing email with invoice attachment")
        foreign = case(other, "Port scan from the server subnet")
        await db.flush()
        # ids now: the objects expire at commit
        current, same_ip, same_words, still_open, no_outcome, unrelated, foreign = (
            c.id for c in (current, same_ip, same_words, still_open, no_outcome, unrelated, foreign))
        every = [current, same_ip, same_words, still_open, no_outcome, unrelated, foreign]
        try:
            for tenant, cases in ((mine, (current, same_ip)), (other, (foreign,))):
                a = Artifact(tenant_id=tenant, artifact_type=ArtifactType.IP, value="10.20.0.15")
                db.add(a)
                await db.flush()
                db.add_all([CaseArtifact(case_id=c, artifact_id=a.id) for c in cases])
            await db.commit()

            found = await similar_closed_cases(db, mine, current)
            assert [p["case_id"] for p in found] == [same_words, same_ip], found  # by score, then newest
            # A shared asset counts like a shared indicator; root cause and what contained it are in the digest
            db.add_all([CaseAsset(case_id=cid, tenant_id=mine, name="FIN-LAPTOP-7") for cid in (current, unrelated)])
            db.add(CaseTask(case_id=unrelated, tenant_id=mine, phase="containment", title="Isolate the laptop", status="done"))
            db.add(ContainmentAction(tenant_id=mine, case_id=unrelated, action="Contain host", target_kind="host",
                                     target="FIN-LAPTOP-7", status="active"))
            await db.execute(update(Case).where(Case.id == unrelated).values(root_cause="phishing", root_cause_detail="invoice lure"))
            await db.commit()
            by_asset = {p["case_id"]: p for p in await similar_closed_cases(db, mine, current, limit=5)}[unrelated]
            assert by_asset["shared_indicators"] == ["fin-laptop-7"] and by_asset["root_cause"] == "phishing (invoice lure)"
            assert by_asset["contained_by"] == ["Contain host on FIN-LAPTOP-7", "Isolate the laptop"]
            assert "root cause: phishing (invoice lure)" in format_precedents([by_asset])
            assert "What contained it then: Contain host on FIN-LAPTOP-7; Isolate the laptop" in format_precedents([by_asset])
            await db.execute(delete(CaseAsset).where(CaseAsset.case_id.in_((current, unrelated))))
            await db.execute(delete(ContainmentAction).where(ContainmentAction.case_id == unrelated))
            await db.execute(delete(CaseTask).where(CaseTask.case_id == unrelated))
            await db.commit()
            by_id = {p["case_id"]: p for p in found}
            assert by_id[same_ip]["shared_indicators"] == ["10.20.0.15"] and by_id[same_ip]["time_to_contain"] == "45 min"
            for excluded in (still_open, no_outcome, unrelated, foreign):
                assert excluded not in by_id
            text = format_precedents(found)
            assert f"Case #{same_ip}" in text and "outcome: false positive" in text and "10.20.0.15 is the scanner" in text
            # another organization's identical case, and its own shared indicator, are never precedent
            assert await similar_closed_cases(db, other, foreign) == []
            assert await similar_closed_cases(db, other, current) == []
            assert "none found" in format_precedents([])
            # a deleted case disappears
            await db.execute(delete(CaseArtifact).where(CaseArtifact.case_id == same_ip))
            await db.execute(delete(Case).where(Case.id == same_ip))
            await db.commit()
            assert [p["case_id"] for p in await similar_closed_cases(db, mine, current)] == [same_words]
        finally:
            await db.rollback()
            tids = [mine, other]
            await db.execute(delete(CaseArtifact).where(CaseArtifact.case_id.in_(every)))
            await db.execute(delete(Artifact).where(Artifact.tenant_id.in_(tids)))
            await db.execute(delete(Case).where(Case.tenant_id.in_(tids)))
            await db.execute(delete(Tenant).where(Tenant.id.in_(tids)))
            await db.commit()
    await engine.dispose()


def test_similar_closed_cases():
    asyncio.run(_scenario())
