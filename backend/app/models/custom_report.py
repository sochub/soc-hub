from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.sql import func

from app.db.base_class import Base


class CustomReport(Base):
    """A saved report of the Reports section: an ordered list of widgets (app/services/report_widgets.py) and the
    period it opens with. Everyone in the organization can read it; admins write it."""
    __tablename__ = "custom_reports"

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    widgets = Column(JSON, nullable=False)   # [{"id", "type", "width": "full"|"half", "config": {...}}]
    period = Column(String(20), nullable=False, default="last_month", server_default="last_month")
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
