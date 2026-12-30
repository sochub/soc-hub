from sqlalchemy import Boolean, Column, Integer, String, Enum, ForeignKey, DateTime, Text, JSON, UniqueConstraint, Index, text
from sqlalchemy.orm import relationship
from sqlalchemy.sql import expression, func
from app.db.base_class import Base
import enum
import datetime

class CaseStatus(str, enum.Enum):
    NEW = "new"
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING = "pending"
    RESOLVED = "resolved"
    CLOSED = "closed"

# Closure fields (all optional): why it happened and whether it could have been prevented. How it was found is
# the case's `source`, set when the case is created.
AVOIDABLE = ("yes", "no", "unknown")
# The root-cause list an organization starts with; tenants.root_causes replaces it once an admin edits it.
DEFAULT_ROOT_CAUSES = ["phishing", "stolen credentials", "unpatched software", "misconfiguration", "insider",
                       "supplier", "unknown"]
CASE_OUTCOMES = ("unknown", "false_positive", "true_positive_with_impact", "true_positive_without_impact", "legitimate")

class CaseSeverity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True, nullable=False)
    description = Column(Text)
    status = Column(Enum(CaseStatus), default=CaseStatus.NEW, index=True)
    severity = Column(Enum(CaseSeverity), default=CaseSeverity.MEDIUM, index=True)

    tags = Column(JSON, default=list)
    source = Column(String, default="user-reported", index=True)
    # Set by the alert_promote workflow node in "group" mode; dedupes alert storms.
    group_key = Column(String, nullable=True)

    owner_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False, index=True)
    playbook_template_id = Column(Integer, ForeignKey("playbook_templates.id", ondelete="SET NULL"), nullable=True)
    outcome = Column(String, nullable=True)
    closing_note = Column(Text, nullable=True)
    root_cause = Column(String(64), nullable=True)        # an entry of the organization's root-cause list
    root_cause_detail = Column(Text, nullable=True)
    avoidable = Column(String(8), nullable=True)          # one of AVOIDABLE
    prevention = Column(Text, nullable=True)              # what would have prevented it
    # Slack: the case's war-room channel and the live alert card (updated in place on changes).
    slack_channel_id = Column(String, nullable=True, index=True)
    slack_channel_name = Column(String, nullable=True)
    slack_channel_created_at = Column(DateTime(timezone=True), nullable=True)
    # SOC-bot listens to this case's war-room channel for artifact/milestone suggestions.
    slack_listen = Column(Boolean, nullable=False, default=False, server_default=expression.false())
    slack_card_channel = Column(String, nullable=True)
    slack_card_ts = Column(String, nullable=True)
    guest_summary = Column(Text, nullable=True)  # analyst-written; the only description guests see
    owner = relationship("User")

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    # Set once, when the case is created past NEW or first moves off it — stops the response SLA clock.
    acknowledged_at = Column(DateTime(timezone=True), nullable=True)
    # Dedupe markers so the SLA sweep emails once per breach, not every scan.
    sla_response_breach_notified_at = Column(DateTime(timezone=True), nullable=True)
    sla_resolution_breach_notified_at = Column(DateTime(timezone=True), nullable=True)
    # Declared incident milestones (NULL = computed; see app.services.milestones). Shared by glance and report.
    first_seen_at = Column(DateTime(timezone=True), nullable=True)
    detected_at = Column(DateTime(timezone=True), nullable=True)
    contained_at = Column(DateTime(timezone=True), nullable=True)
    recovered_at = Column(DateTime(timezone=True), nullable=True)

    alerts = relationship("Alert", back_populates="case")
    timeline_events = relationship("TimelineEvent", back_populates="case")
    case_artifacts = relationship("CaseArtifact", back_populates="case", cascade="all, delete-orphan")
    links = relationship("CaseLink", back_populates="case")
    iocs = relationship("IOC", back_populates="case")
    tasks = relationship("CaseTask", back_populates="case", cascade="all, delete-orphan")

class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        # Webhook ingest is idempotent on this key (see alerts.ingest_alert).
        UniqueConstraint("tenant_id", "source", "external_id", name="uq_alerts_tenant_source_external"),
        Index("ix_alerts_tenant_created_at", "tenant_id", "created_at"),  # retention purge, received-time filters
        Index("ix_alerts_tenant_fingerprint", "tenant_id", "fingerprint"),  # pre-triage history lookups
        Index("ix_alerts_tenant_priority", "tenant_id", "priority"),  # sort by priority
        Index("ix_alerts_tenant_device", "tenant_id", "device"),  # dashboard: top devices
        Index("ix_alerts_case_id", "case_id", postgresql_where=text("case_id IS NOT NULL")),  # a case's alerts, milestones
    )

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String, index=True)  # e.g., "EDR", "SIEM"
    external_id = Column(String, index=True)
    title = Column(String)
    payload = Column(JSON)  # Raw alert data
    status = Column(String, default="pending")  # pending, promoted, dismissed
    dismiss_reason = Column(Text, nullable=True)
    severity = Column(String, nullable=False, default="medium", server_default="medium", index=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    # Set when a suppression rule dismissed the alert, at ingest or when run over pending alerts.
    suppression_rule_id = Column(Integer, ForeignKey("suppression_rules.id", ondelete="SET NULL"), nullable=True, index=True)

    # Stamped by the minute sweep (app.tasks.pretriage) for every organization: what kind of alert this is and
    # the host it is about. The dashboard groups by them; pre-triage reads its history by fingerprint.
    fingerprint = Column(String(300), nullable=True)  # source + title with the variable parts replaced
    device = Column(String(200), nullable=True)  # lower case; NULL = the alert names no host
    # Alert pre-triage (app.services.pretriage), NULL until an organization turns it on.
    priority = Column(Integer, nullable=True)  # 0-100; NULL = not scored
    pretriage = Column(JSON, nullable=True)  # verdict, confidence, reasons, signals, proposed/taken action

    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False, index=True)
    case = relationship("Case", back_populates="alerts")

    created_at = Column(DateTime(timezone=True), server_default=func.now())

class TimelineEvent(Base):
    __tablename__ = "timeline_events"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)  # System events may have no user
    event_type = Column(String)  # comment, status_change, artifact_added, etc.
    content = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    shared_with_guests = Column(Boolean, nullable=False, default=False, server_default="false")
    guest_id = Column(Integer, ForeignKey("case_guests.id", ondelete="SET NULL"), nullable=True)
    guest = relationship("CaseGuest", lazy="joined")
    via = Column(String(16), nullable=True)  # set when an MCP client wrote this entry on behalf of user_id
    via_client = Column(String(200), nullable=True)
    pinned = Column(Boolean, nullable=False, default=False, server_default="false")  # shown on the incident glance
    updated_at = Column(DateTime(timezone=True), nullable=True, onupdate=func.now())

    @property
    def guest_email(self):
        return self.guest.email if self.guest is not None else None

    case = relationship("Case", back_populates="timeline_events")
    user = relationship("User")

class CaseLink(Base):
    __tablename__ = "case_links"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id", ondelete="CASCADE"), nullable=False)
    tenant_id = Column(Integer, ForeignKey("tenants.id"), nullable=False, index=True)
    system = Column(String)  # e.g., "jira", "halopsa", "connectwise"
    external_id = Column(String) # e.g., "SEC-123"
    url = Column(String)
    # Ticket sync (app/services/ticket_sync.py): one ticket per case task. NULL connection_id or task_id = a plain
    # link that is never synced.
    task_id = Column(Integer, ForeignKey("case_tasks.id", ondelete="CASCADE"), nullable=True, index=True)
    connection_id = Column(Integer, ForeignKey("ticket_connections.id", ondelete="SET NULL"), nullable=True, index=True)
    remote_status = Column(String, nullable=True)
    remote_closed = Column(Boolean, nullable=False, default=False, server_default="false")
    remote_cursor = Column(String, nullable=True)  # last remote comment id imported
    pushed_note_id = Column(Integer, nullable=True)  # last timeline_events.id pushed to the ticket
    pushed_case_status = Column(String, nullable=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    case = relationship("Case", back_populates="links")


import app.audit.via  # noqa: E402,F401  registers the TimelineEvent before_insert listener
