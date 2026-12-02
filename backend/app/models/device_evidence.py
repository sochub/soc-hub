from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.sql import func

from app.db.base_class import Base

# ok: evidence stored · offline: the device is known but not reachable now (what the tool already holds is stored)
# ambiguous: more than one device matched · not_found · error · skipped (never-query list, hourly cap)
STATUSES = ("ok", "offline", "ambiguous", "not_found", "error", "skipped")


class DeviceEvidence(Base):
    """One read-only pull of what an endpoint tool knows about a case asset: which tool, when, which queries ran
    and what came back. Everything in `device` and `sections` came from the tool and is untrusted text."""
    __tablename__ = "device_evidence"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(Integer, ForeignKey("case_assets.id", ondelete="CASCADE"), nullable=False, index=True)
    tool = Column(String(40), nullable=False)       # the tool's name as the workflow gives it ("Fleet")
    run_id = Column(Integer, ForeignKey("workflow_runs.id", ondelete="SET NULL"), nullable=True)  # the run that pulled it
    status = Column(String(16), nullable=False)
    device = Column(JSON, nullable=True)     # {id, hostname, os, os_version, last_seen, user, healthy, ...}
    sections = Column(JSON, nullable=False, default=list)  # [{title, rows: [..], truncated: bool}]
    queries = Column(JSON, nullable=False, default=list)   # names of what was asked, in order
    live_queries = Column(Integer, nullable=False, default=0, server_default="0")  # counted against the hourly cap
    detail = Column(Text, nullable=True)     # why it is not "ok", in words safe to show (never a provider message)
    trigger = Column(String(16), nullable=False, default="manual")  # manual | triage
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
