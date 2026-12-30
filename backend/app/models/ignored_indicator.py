from sqlalchemy import Boolean, CheckConstraint, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.sql import false as sa_false, func
from app.db.base_class import Base


class IgnoredList(Base):
    """A named list of ignored indicators kept by super admins for every organization. While it is shared, admins can
    subscribe their organization; its entries then count as if they were on that organization's own list."""
    __tablename__ = "ignored_lists"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False, unique=True)
    description = Column(String(500), nullable=True)
    shared = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    # The organization the author was working in. It has no rights on the list.
    author_tenant_id = Column(Integer, ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True)
    # Whether organizations see the author and that organization. Off by default: it names one organization to others.
    show_author = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class IgnoredListSubscription(Base):
    __tablename__ = "ignored_list_subscriptions"
    __table_args__ = (UniqueConstraint("tenant_id", "list_id", name="uq_ignored_list_subscription"),)

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True)
    list_id = Column(Integer, ForeignKey("ignored_lists.id", ondelete="CASCADE"), nullable=False, index=True)
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class IgnoredIndicator(Base):
    """An address, range or domain that many unrelated alerts share (a CDN, a public resolver): alert pre-triage does
    not count a match on it. An expired entry stays listed, without effect, until renewed.

    It belongs to one organization (tenant_id) or to one central list (list_id, tenant_id NULL), never both."""
    __tablename__ = "ignored_indicators"
    __table_args__ = (UniqueConstraint("tenant_id", "pattern", name="uq_ignored_indicator"),
                      UniqueConstraint("list_id", "pattern", name="uq_ignored_indicator_list"),
                      CheckConstraint("(tenant_id IS NULL) <> (list_id IS NULL)", name="ck_ignored_indicator_owner"))

    id = Column(Integer, primary_key=True, index=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=True, index=True)
    list_id = Column(Integer, ForeignKey("ignored_lists.id", ondelete="CASCADE"), nullable=True)
    pattern = Column(String(255), nullable=False)  # as ignored_indicators.normalise_pattern returns it
    note = Column(String(200), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)  # NULL = never
    created_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
