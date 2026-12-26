import warnings

from typing import List, Literal, Optional
from ipaddress import ip_network
from urllib.parse import urlsplit

from pydantic_settings import BaseSettings
from pydantic import Field, field_validator, model_validator

# Placeholder values shipped in .env.example / docker-compose that must never
# reach a production deployment.
_WEAK_SECRET_KEYS = {
    "changeme",
    "your-secret-key-here-change-in-production",
}
_MIN_SECRET_KEY_LENGTH = 32
# The docker-compose local-dev Postgres password; never acceptable in production.
_WEAK_DB_PASSWORDS = {"password", "sochub-change-me", "CHANGE_ME"}
# Public/placeholder Redis passwords (the compose dev default is "devredispass").
_WEAK_REDIS_PASSWORDS = {"devredispass", "changeme", "redis", "sochub-change-me", "CHANGE_ME"}
# (sochub-change-me: the old Helm chart placeholder; CHANGE_ME: .env.prod.example.)
# Hosts REJECTED as public URLs in production (a deny list, nothing binds to them).
_LOCAL_HOSTS = {"", "localhost", "127.0.0.1", "::1", "0.0.0.0"}  # nosec B104

class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://user:password@localhost:5432/sicms"
    SECRET_KEY: str = "changeme"
    # At-rest encryption of stored secrets (app/utils/crypto.py). Optional: when unset the key is derived
    # from SECRET_KEY with HKDF under its own label (never SECRET_KEY itself). Set it (>= 32 random chars)
    # so a SECRET_KEY leak no longer exposes stored integration credentials. When changing it, move the old
    # value into ENCRYPTION_KEYS_PREVIOUS (comma-separated) and run `python -m app.scripts.reencrypt_secrets`.
    # Required in production.
    ENCRYPTION_KEY: Optional[str] = None
    ENCRYPTION_KEYS_PREVIOUS: str = ""
    # Keep the SECRET_KEY-derived keys (the legacy sha256(SECRET_KEY) key and, once ENCRYPTION_KEY is set, the
    # HKDF(SECRET_KEY) key) in the decryption ring so data written before ENCRYPTION_KEY was configured still
    # opens. Set False after `python -m app.scripts.reencrypt_secrets`, so a SECRET_KEY leak opens nothing.
    ENCRYPTION_KEEP_LEGACY_KEYS: bool = True
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_IDLE_DAYS: int = 30
    # Absolute lifetime of every session (web and OAuth/MCP), however active. A tenant's session_max_minutes
    # can only make it shorter.
    SESSION_MAX_DAYS: int = Field(30, ge=1)

    # Security mode. The credential guard below is enforced ONLY in
    # "production" (the default, so a forgotten setting fails closed);
    # "development"/"test" downgrade it to warnings.
    ENVIRONMENT: Literal["production", "development", "test"] = "production"
    # Logging only — has no effect on security checks.
    DEBUG: bool = False
    # Log every SQL statement (SQLAlchemy echo).
    SQL_ECHO: bool = False
    # SQLAlchemy connection pool per process (API, each worker process). Size it so that
    # (api + worker processes) x (DB_POOL_SIZE + DB_MAX_OVERFLOW) stays under PostgreSQL max_connections.
    DB_POOL_SIZE: int = Field(10, ge=1)
    DB_MAX_OVERFLOW: int = Field(20, ge=0)

    # Login brute-force throttling (see app.core.login_throttle). Counts
    # attempts per fixed window. All must be >= 1 (0 refuses to boot).
    LOGIN_WINDOW_SECONDS: int = Field(900, ge=1)
    LOGIN_MAX_PER_EMAIL_IP: int = Field(5, ge=1)   # hard lock for one (email, client IP)
    LOGIN_MAX_PER_EMAIL: int = Field(30, ge=1)     # global cap per email (distributed guessing)
    LOGIN_MAX_PER_IP: int = Field(20, ge=1)        # per client IP, failures only

    # Reverse proxies whose X-Real-IP / X-Forwarded-For we believe (comma-separated CIDRs), see
    # app.core.login_throttle.client_ip. The default covers loopback and the private ranges Docker
    # bridge networks and Kubernetes pod networks use, i.e. the bundled nginx in compose/Helm. Any
    # other peer is identified by its socket address and its forwarding headers are ignored.
    TRUSTED_PROXY_CIDRS: str = "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"

    @field_validator("TRUSTED_PROXY_CIDRS")
    @classmethod
    def _valid_proxy_cidrs(cls, v: str) -> str:
        for cidr in v.split(","):
            if cidr.strip():
                ip_network(cidr.strip(), strict=False)  # ValueError -> refuse to boot
        return v

    REDIS_URL: str = "redis://localhost:6379"

    # Bearer token for GET /metrics (Prometheus, app/api/metrics.py). Unset or blank = the endpoint answers 404.
    METRICS_TOKEN: Optional[str] = None

    @field_validator("METRICS_TOKEN", mode="before")
    @classmethod
    def _blank_metrics_token_is_none(cls, v):
        return (v.strip() or None) if isinstance(v, str) else v

    # Hostnames an OIDC IdP may resolve to a private address (self-hosted IdP on an
    # internal network). Exact-match, operator-controlled.
    OIDC_PRIVATE_HOSTS: list[str] = []

    # Hostnames a tenant mailbox (IMAP email intake) may resolve to a private address (self-hosted mail
    # server on an internal network). Exact-match, operator-controlled.
    MAILBOX_PRIVATE_HOSTS: list[str] = []

    # Hostnames a tenant's MISP server URL (threat-intel enrichment) may resolve to a private address
    # (self-hosted MISP on an internal network). Exact-match, operator-controlled.
    MISP_PRIVATE_HOSTS: list[str] = []

    # Platform-level switch: may a host on a tenant's HTTP allowlist (workflow HTTP node, OAuth token URL,
    # tenant AI api_base) resolve to a private address (RFC 1918, CGNAT 100.64/10, ULA fc00::/7)? Off by
    # default. Enabling it lets every tenant admin reach private addresses, including the platform's own
    # internal network (wildcard DNS, container network names): single-tenant/on-prem deployments only.
    # Loopback, link-local and cloud metadata addresses are blocked regardless.
    WORKFLOW_ALLOW_PRIVATE_ALLOWLIST: bool = False

    # CORS: comma-separated list of allowed origins. Empty = no cross-origin
    # access (frontend is served same-origin behind nginx). Stored as a raw
    # string and parsed via `cors_origins` to avoid pydantic-settings' JSON
    # decoding of complex-typed env vars.
    BACKEND_CORS_ORIGINS: str = ""

    # Note: webhook auth is per-webhook (Webhook.api_key, one or more per
    # tenant), not a single global key — see app.api.deps.get_webhook_from_key.

    # Jira Integration
    # Deprecated and ignored: ticketing is configured per tenant (Settings → Ticketing). Kept so an
    # existing .env that still sets them doesn't fail to load.
    JIRA_URL: str | None = None
    JIRA_USER: str | None = None
    JIRA_API_TOKEN: str | None = None

    # Ollama Configuration
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3"
    # False asks reasoning models (e.g. lfm3, qwen3, deepseek-r1) to answer without their hidden "thinking" pass,
    # which on local hardware is most of the wait. Models that don't think ignore it.
    OLLAMA_THINKING: bool = True

    # --- AI provider (deployment default; see docs/configuration.md) ---
    # Unset AI_PROVIDER keeps the legacy behaviour: Ollama at OLLAMA_BASE_URL/OLLAMA_MODEL.
    AI_PROVIDER: Optional[Literal["ollama", "openai", "openai_compatible", "anthropic",
                                  "gemini", "vertex", "bedrock"]] = None
    AI_MODEL: Optional[str] = None
    AI_API_BASE: Optional[str] = None
    AI_API_KEY: Optional[str] = None
    AI_AWS_REGION: Optional[str] = None
    VERTEX_PROJECT: Optional[str] = None
    VERTEX_LOCATION: Optional[str] = None
    AI_TIMEOUT_SECONDS: float = Field(120, gt=0)
    AI_ALLOW_TENANT_OVERRIDE: bool = True

    # Threat-intel enrichment kill switch: False stops all automatic enqueueing.
    ENRICHMENT_ENABLED: bool = True

    # Security briefs: the sochub-run VulnDigest briefs feed (exploited and notable vulnerabilities, with IOCs)
    # every briefs-enabled organization gets as a built-in source. Empty string = no central feed.
    BRIEFS_CENTRAL_FEED_URL: str = "https://vulndigest.sochub.io/briefs.xml"

    # --- Evidence attachment storage ---
    STORAGE_BACKEND: Literal["local", "s3"] = "local"
    STORAGE_LOCAL_PATH: str = "/data/attachments"
    S3_BUCKET: Optional[str] = None
    S3_REGION: Optional[str] = None
    S3_ENDPOINT_URL: Optional[str] = None
    S3_PREFIX: str = ""
    # Server-side encryption header sent with uploads. Unset: AES256 on AWS (no S3_ENDPOINT_URL), none on
    # S3-compatible stores (many reject the header). "none" never sends it.
    S3_SSE: Optional[Literal["AES256", "aws:kms", "none"]] = None
    MAX_UPLOAD_MB: int = Field(100, ge=1, le=5120)
    REPORT_RENDER_TIMEOUT_SECONDS: int = Field(60, ge=5, le=600)

    @field_validator("AI_PROVIDER", mode="before")
    @classmethod
    def _blank_provider_is_none(cls, v):
        return None if isinstance(v, str) and not v.strip() else v

    @field_validator("S3_BUCKET", "S3_REGION", "S3_ENDPOINT_URL", "S3_SSE", mode="before")
    @classmethod
    def _blank_s3_is_none(cls, v):
        return None if isinstance(v, str) and not v.strip() else v

    @property
    def s3_sse(self) -> Optional[str]:
        """ServerSideEncryption value for S3 uploads, or None to send no SSE header."""
        sse = self.S3_SSE or ("none" if self.S3_ENDPOINT_URL else "AES256")
        return None if sse == "none" else sse

    # SMTP (optional — invitations work without it)
    SMTP_HOST: str | None = None
    SMTP_PORT: int = 587
    SMTP_USER: str | None = None
    SMTP_PASSWORD: str | None = None
    SMTP_FROM_EMAIL: str | None = None

    # --- Untrusted input / integrations hardening (security audit 2026-11-10) ---
    # Dev only: allow SMTP login/send without TLS (a local relay such as mailpit). Never in production.
    SMTP_ALLOW_PLAINTEXT: bool = False
    # Email intake: messages above this size are not fetched; they are moved to the Failed folder.
    EMAIL_MAX_MESSAGE_MB: int = Field(25, ge=1, le=200)
    # email_ask_user workflow node: emails per tenant per hour.
    EMAIL_ASK_HOURLY_CAP: int = Field(30, ge=1, le=10000)
    # Alert webhook: requests per webhook key per minute (fixed window).
    ALERT_WEBHOOK_PER_MINUTE: int = Field(600, ge=1, le=100000)

    # Invitation settings
    INVITATION_EXPIRE_HOURS: int = 48  # 2 days
    GUEST_LINK_EXPIRE_HOURS: int = 72  # guest magic link; the link is a bearer credential

    # Frontend URL for invitation links
    FRONTEND_URL: str = "http://localhost:80"

    # Externally visible origin (behind nginx) used to build SAML SP URLs
    # (entity id, ACS, metadata) and post-SSO redirects.
    PUBLIC_BASE_URL: str = "http://localhost"

    @property
    def cors_origins(self) -> List[str]:
        """Parsed list of allowed CORS origins."""
        return [o.strip() for o in self.BACKEND_CORS_ORIGINS.split(",") if o.strip()]

    @model_validator(mode="after")
    def validate_secret_key(self) -> "Settings":
        """Refuse to boot with weak secrets in production.

        Enforced only when ENVIRONMENT == "production" (DEBUG is irrelevant).
        A predictable HS256 key lets anyone forge tokens for any user/role, an
        unauthenticated (or default-password) Redis lets anyone who reaches it
        inject Celery tasks, and the compose default DB password is public — so
        in production each is a hard failure. Outside production we only warn,
        to keep local development frictionless. Separately (any environment),
        STORAGE_BACKEND=s3 without S3_BUCKET is always a hard error.
        """
        if self.STORAGE_BACKEND == "s3" and not self.S3_BUCKET:
            raise ValueError("S3_BUCKET is required when STORAGE_BACKEND=s3")
        problems = []
        if (
            self.SECRET_KEY in _WEAK_SECRET_KEYS
            or len(self.SECRET_KEY) < _MIN_SECRET_KEY_LENGTH
        ):
            problems.append(
                "SECRET_KEY is weak: it is a known placeholder or shorter than "
                f"{_MIN_SECRET_KEY_LENGTH} characters. Generate a strong key, e.g. "
                "`python -c \"import secrets; print(secrets.token_urlsafe(48))\"`."
            )
        if not self.ENCRYPTION_KEY:
            problems.append(
                "ENCRYPTION_KEY is not set: stored secrets are then encrypted with a key derived from SECRET_KEY. "
                f"Set ENCRYPTION_KEY (>= {_MIN_SECRET_KEY_LENGTH} random characters, different from SECRET_KEY)."
            )
        elif (
            len(self.ENCRYPTION_KEY) < _MIN_SECRET_KEY_LENGTH or self.ENCRYPTION_KEY == self.SECRET_KEY
        ):
            problems.append(
                f"ENCRYPTION_KEY must be at least {_MIN_SECRET_KEY_LENGTH} characters and differ from "
                "SECRET_KEY."
            )
        if self.METRICS_TOKEN and len(self.METRICS_TOKEN) < _MIN_SECRET_KEY_LENGTH:
            problems.append(
                f"METRICS_TOKEN must be at least {_MIN_SECRET_KEY_LENGTH} characters (leave it empty to turn "
                "/metrics off)."
            )
        redis_password = urlsplit(self.REDIS_URL).password
        if not redis_password:
            problems.append(
                "REDIS_URL has no password. Run Redis with --requirepass and use "
                "redis://:<password>@host:6379/0."
            )
        elif redis_password in _WEAK_REDIS_PASSWORDS:
            problems.append(
                "REDIS_URL uses a known default password. Set a strong REDIS_PASSWORD."
            )
        for name in ("PUBLIC_BASE_URL", "FRONTEND_URL"):
            # Session cookies are Secure only over https, and these URLs go into emails and SSO redirects.
            url = urlsplit(getattr(self, name))
            if url.scheme != "https" or (url.hostname or "") in _LOCAL_HOSTS:
                problems.append(f"{name} must be the public https:// URL of this deployment (not localhost).")
        if urlsplit(self.DATABASE_URL).password in _WEAK_DB_PASSWORDS:
            problems.append(
                "DATABASE_URL uses the local-development default password. Set a "
                "strong POSTGRES_PASSWORD."
            )
        if problems and self.ENVIRONMENT == "production":
            raise ValueError(" ".join(problems))
        for message in problems:
            warnings.warn(message, stacklevel=2)
        return self

    class Config:
        env_file = ".env"

settings = Settings()
