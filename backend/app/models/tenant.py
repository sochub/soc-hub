from sqlalchemy import Boolean, Column, Integer, JSON, LargeBinary, String, Text, DateTime
from sqlalchemy.sql import func, false as sa_false, true as sa_true
from app.db.base_class import Base

LOGIN_METHODS = ("password", "saml", "oidc")


class Tenant(Base):
    __tablename__ = "tenants"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, nullable=False)
    slug = Column(String, unique=True, nullable=False, index=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    workflow_http_allowlist = Column(JSON, nullable=False, default=list, server_default="[]")
    require_mfa = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    # Browser session policy; NULL = platform default (REFRESH_IDLE_DAYS idle, no absolute cap).
    session_idle_minutes = Column(Integer, nullable=True)
    session_max_minutes = Column(Integer, nullable=True)
    guest_domain_allowlist = Column(JSON, nullable=False, default=list, server_default="[]")
    copilot_tools = Column(JSON, nullable=True)  # connected systems for copilot tools, see app.services.copilot_tools
    alert_pretriage = Column(JSON, nullable=True)  # alert pre-triage settings, see app.services.pretriage.normalise
    device_sources = Column(JSON, nullable=True)  # device evidence settings, see app.device_evidence.config
    checklists = Column(Text, nullable=True)  # None = app.services.checklists.BUILTIN_TEXT
    root_causes = Column(JSON, nullable=True)  # None = app.models.case.DEFAULT_ROOT_CAUSES
    mcp_enabled = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    # Security briefs (app/services/briefs.py): off by default; built-in source ids this organization switched off.
    briefs_enabled = Column(Boolean, nullable=False, default=False, server_default=sa_false())
    # Flag briefs whose indicators / CVEs are among this organization's artifacts and IOCs (matched at read time).
    briefs_correlate = Column(Boolean, nullable=False, default=True, server_default=sa_true())
    briefs_disabled_sources = Column(JSON, nullable=False, default=list, server_default="[]")
    guest_require_sso = Column(Boolean, nullable=False, default=False, server_default=sa_false())  # superseded by guest_login_method
    # How members / external guests sign in: one of LOGIN_METHODS
    member_login_method = Column(String, nullable=False, default="password", server_default="password")
    guest_login_method = Column(String, nullable=False, default="password", server_default="password")
    # Incident report branding (cover, headers). Logo is a validated PNG/JPEG, <= 256 KB.
    report_org_name = Column(String(120), nullable=True)
    report_accent = Column(String(7), nullable=True)
    report_disclaimer = Column(Text, nullable=True)
    report_logo = Column(LargeBinary, nullable=True)
    report_logo_mime = Column(String(16), nullable=True)
    # Weekly client summary (app/services/portfolio.py), emailed to these addresses; [] = off.
    digest_recipients = Column(JSON, nullable=False, default=list, server_default="[]")
    digest_last_sent_at = Column(DateTime(timezone=True), nullable=True)
    # What admins tell the copilot and AI triage about this organization (app.services.ai_service.PROFILE_MAX_CHARS).
    ai_profile = Column(Text, nullable=True)
