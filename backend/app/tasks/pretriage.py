import logging

from sqlalchemy import select

from app.tasks.runner import _run_async
from app.worker import celery_app

logger = logging.getLogger(__name__)


async def sweep_all() -> None:
    from app.db.session import AsyncSessionLocal
    from app.models.tenant import Tenant
    from app.services import pretriage
    from app.services.ai_service import AIService
    async with AsyncSessionLocal() as db:
        tenants = (await db.execute(select(Tenant.id, Tenant.alert_pretriage).where(Tenant.is_active.isnot(False)))).all()
    for tenant_id, cfg in tenants:
        try:
            async with AsyncSessionLocal() as db:
                # every organization: the kind and device the alerts dashboard groups by (newest first, so a long
                # history fills in over the following sweeps)
                await pretriage.stamp(db, tenant_id)
                if pretriage.normalise(cfg)["mode"] == "off":
                    continue
                done = await pretriage.sweep_tenant(db, tenant_id, cfg, ai=AIService(tenant_id=tenant_id))
            if done["scored"] or done["waiting"]:
                logger.info("alert pre-triage tenant=%s %s", tenant_id, done)
        except Exception:  # one organization's failure must not stop the others
            logger.exception("alert pre-triage failed for tenant %s", tenant_id)


# ponytail: one sweep a minute, one organization after another; a task per organization if a sweep outlasts it.
@celery_app.task(acks_late=True, soft_time_limit=540, time_limit=600)
def sweep_task():
    _run_async(sweep_all())
