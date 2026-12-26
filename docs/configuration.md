# Configuration

Backend settings come from environment variables (see `backend/.env.example`).
Copy it to `backend/.env` and adjust.

> Setting up SSO, two-factor, guests, Slack or the copilot? The
> [configuration guide](configuration-guide.md) walks through each screen and explains the common errors.

## docker-compose (`.env` next to `docker-compose.yml`)

See `.env.example`. These are interpolated into `docker-compose.yml`; the
backend and worker get `DATABASE_URL` / `REDIS_URL` built from them.

| Variable | Description | Default |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | Postgres credentials (applied only when the volume is first initialised) | `user` / `password` / `sicms` |
| `REDIS_PASSWORD` | Redis `requirepass`; embedded in `REDIS_URL` | `devredispass` |
| `ENVIRONMENT` | Passed to backend + worker (see below). Unset → `production` | `production` (`.env.example`: `development`) |

> **Production:** use `ENVIRONMENT=production` and strong, URL-safe
> `POSTGRES_PASSWORD` and `REDIS_PASSWORD`. In production the backend refuses to
> boot with a weak `SECRET_KEY`, a missing or weak `ENCRYPTION_KEY`, a `REDIS_URL`
> without a password or with a known default one (`devredispass`, `changeme`, `redis`),
> a `DATABASE_URL` using the password `password`, or a `PUBLIC_BASE_URL` / `FRONTEND_URL`
> that is not a public `https://` URL. `development`/`test` only log warnings for these.

## Core

| Variable | Description | Default |
|---|---|---|
| `DATABASE_URL` | PostgreSQL DSN (asyncpg) | `postgresql+asyncpg://user:password@db:5432/sicms` |
| `SECRET_KEY` | JWT signing key. **≥32 chars, not a placeholder** — in production the app refuses to boot with a weak key. Generate: `python -c "import secrets; print(secrets.token_urlsafe(48))"` | _placeholder_ |
| `ENCRYPTION_KEY` | Root key for secrets stored at rest (Slack tokens, workflow secrets, SSO/AI/enrichment credentials, two-factor seeds). **Required in production**: ≥32 chars and different from `SECRET_KEY`, or the app refuses to boot. Outside production it may be unset (with a warning); the key is then derived from `SECRET_KEY`. See [Encryption at rest and key rotation](#encryption-at-rest-and-key-rotation) | _(unset)_ |
| `ENCRYPTION_KEYS_PREVIOUS` | Comma-separated former `ENCRYPTION_KEY` values, still accepted for decryption during a rotation | _(empty)_ |
| `REDIS_URL` | Redis connection string. In production **must include a strong (non-default) password** | `redis://:<REDIS_PASSWORD>@redis:6379/0` (compose) |
| `METRICS_TOKEN` | Bearer token for the Prometheus endpoint `GET /metrics`. Unset = the endpoint is off (404). In production at least 32 characters, or the app refuses to boot. See [Monitoring with Prometheus](deployment.md#monitoring-with-prometheus) | _(unset)_ |
| `ENVIRONMENT` | Security mode: `production` \| `development` \| `test`. The credential checks above are hard failures **only** in `production`; otherwise they warn | `production` |
| `DEBUG` | Logging only — no effect on security checks | `false` |
| `SQL_ECHO` | Log every SQL statement (SQLAlchemy echo) | `false` |
| `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` | Database connections each process keeps open / may open on top under load. Every API and worker process has its own pool, so keep (processes) x (`DB_POOL_SIZE` + `DB_MAX_OVERFLOW`) below PostgreSQL `max_connections` (or your pooler's limit). Connections are checked before use (`pool_pre_ping`), so a database restart or idle-timeout drop does not fail requests | `10` / `20` |
| `BACKEND_CORS_ORIGINS` | Comma-separated allowed origins. Empty = same-origin only | _(empty)_ |
| `PUBLIC_BASE_URL` | Externally visible origin (behind nginx). Used to build SAML SP URLs and post-SSO redirects. Production requires a public `https://` URL | `http://localhost` |
| `FRONTEND_URL` | Where the UI is served (links in emails, post-login redirects). Production requires a public `https://` URL | `http://localhost:80` |
| `OIDC_PRIVATE_HOSTS` | JSON list of hostnames an OIDC IdP may resolve to a private address (self-hosted IdP on an internal network). Exact match; see [sso/oidc.md](sso/oidc.md) | `[]` |
| `WORKFLOW_ALLOW_PRIVATE_ALLOWLIST` | Platform switch (operator only): may a host on a tenant's **HTTP allowlist** resolve to a private address (RFC 1918, CGNAT `100.64.0.0/10`, ULA `fc00::/7`)? Needed for workflows / tenant AI endpoints that call on-prem tools. **Enabling it lets every tenant admin reach private addresses, including the platform's own internal network** (any multi-label name that resolves there, e.g. via wildcard DNS or container/cluster network names such as `db.svc.cluster.local`). Enable it only on single-tenant or on-prem deployments. Loopback, link-local and cloud metadata addresses stay blocked either way. See [workflows/README.md](workflows/README.md#http-allowlist-and-ssrf) | `false` |

## AI provider

All AI features (Copilot, case analysis, triage) go through one provider layer
(LiteLLM, `backend/app/ai/`). The **deployment default** comes from the env vars
below. A tenant admin can optionally **override** it for their tenant under
**Integrations → AI provider**.

| Variable | Description | Default |
|---|---|---|
| `AI_PROVIDER` | `ollama` \| `openai` \| `openai_compatible` \| `anthropic` \| `gemini` \| `vertex` \| `bedrock`. Unset or blank means `ollama` | _(unset)_ |
| `AI_MODEL` | Model name without a provider prefix, e.g. `gpt-4o-mini`. For Ollama it falls back to `OLLAMA_MODEL` | _(unset)_ |
| `AI_API_BASE` | Endpoint for `ollama` / `openai_compatible`. For Ollama it falls back to `OLLAMA_BASE_URL` | _(unset)_ |
| `AI_API_KEY` | Key for `openai` / `anthropic` / `gemini` (optional for `openai_compatible`) | _(unset)_ |
| `AI_AWS_REGION` | Bedrock region. Falls back to `AWS_REGION`, then `AWS_DEFAULT_REGION` | _(unset)_ |
| `VERTEX_PROJECT` / `VERTEX_LOCATION` | Vertex AI project and region | _(unset)_ |
| `AI_TIMEOUT_SECONDS` | Per-call timeout (must be > 0) | `120` |
| `AI_ALLOW_TENANT_OVERRIDE` | Allow tenant admins to set their own provider | `true` |
| `OLLAMA_BASE_URL` / `OLLAMA_MODEL` | Legacy Ollama settings, still honoured. Under docker compose the model is set to `llama3.2:3b` in `docker-compose.yml` (edit it there; `backend/.env` doesn't override it) | `http://localhost:11434` / `llama3` |
| `OLLAMA_THINKING` | `false` asks Ollama reasoning models (lfm3, qwen3, deepseek-r1, ...) to answer without their hidden thinking pass. On local hardware that pass is most of the wait: with `lfm3:1.7b` on an M4 Pro a case-sized question went from 14 s to under 2 s. Models that don't think ignore it | `true` |

**Backward compatibility.** With `AI_PROVIDER` unset, nothing changes: the app
uses Ollama at `OLLAMA_BASE_URL` with `OLLAMA_MODEL`, as before.

The settings are read from the backend environment or `backend/.env` (see
`backend/.env.example`). `docker-compose.yml` does not pass `AI_*` through, so
under compose put them in `backend/.env`. That file is bind-mounted into the
backend and worker containers. Restart both containers after a change.

Cloud SDK variables are different. `AWS_REGION` / `AWS_DEFAULT_REGION`, the
`AWS_*` credential variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
`AWS_SESSION_TOKEN`, `AWS_PROFILE`, ...) and `GOOGLE_APPLICATION_CREDENTIALS` are
read by boto3 and google-auth straight from the process environment. Pydantic
reads `backend/.env` into the settings object but does not export it to
`os.environ`, so these variables have no effect in `backend/.env`. Set them as
real environment variables: in the backend and worker `environment:` section of
`docker-compose.yml`, or on the host. (`AI_AWS_REGION` is an app setting and does
work from `backend/.env`.)

> Model choice matters for the copilot's action reliability. With Ollama,
> larger models such as `llama3.1:8b` and `qwen2.5` emit structured actions more reliably than the
> default `llama3.2:3b`, at the cost of more RAM.

### Examples

```bash
# Ollama, local (the default). These two lines are equivalent to leaving AI_* unset.
AI_PROVIDER=ollama
AI_MODEL=llama3.1                       # AI_API_BASE falls back to OLLAMA_BASE_URL

# OpenAI
AI_PROVIDER=openai
AI_MODEL=gpt-4o-mini
AI_API_KEY=sk-...

# OpenAI-compatible server (vLLM, LM Studio, LocalAI, ...)
AI_PROVIDER=openai_compatible
AI_MODEL=meta-llama/Llama-3.1-8B-Instruct
AI_API_BASE=http://vllm:8000/v1
# AI_API_KEY=...                        # only if the server requires one

# Anthropic
AI_PROVIDER=anthropic
AI_MODEL=claude-sonnet-4-5
AI_API_KEY=sk-ant-...

# Google Gemini (AI Studio key)
AI_PROVIDER=gemini
AI_MODEL=gemini-2.0-flash
AI_API_KEY=AIza...

# Google Vertex AI with Application Default Credentials
# (GOOGLE_APPLICATION_CREDENTIALS, gcloud ADC, or the GCE/GKE service account)
AI_PROVIDER=vertex
AI_MODEL=gemini-2.0-flash
VERTEX_PROJECT=my-project
VERTEX_LOCATION=us-central1

# AWS Bedrock with an instance / task role (no keys in config).
# Use an inference profile id (us./eu./apac./global. prefix): newer models only run through one.
AI_PROVIDER=bedrock
AI_MODEL=us.anthropic.claude-sonnet-4-5-20250929-v1:0
AI_AWS_REGION=us-east-1
```

### AWS credentials (Bedrock)

The deployment default never stores AWS keys. boto3's standard credential chain
applies, in this order:

1. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
2. Shared config and credentials files / `AWS_PROFILE`
3. Web identity token (EKS IRSA, `AWS_WEB_IDENTITY_TOKEN_FILE`)
4. ECS / Fargate task role
5. EC2 instance profile (IMDS)

The deployment identity needs the [Bedrock permissions below](#bedrock-permissions-and-model-access).

#### Bedrock permissions and model access

sochub calls the **Converse** API (the `bedrock-runtime` endpoint of the configured region), which
AWS authorizes as `bedrock:InvokeModel`.

**Model id.** Paste one of:

- an **inference profile id**, e.g. `us.anthropic.claude-sonnet-4-5-20250929-v1:0` (cross-region:
  `us.` / `eu.` / `apac.` …, or `global.`). Most current models can only be called this way;
- a base **model id**, e.g. `anthropic.claude-3-haiku-20240307-v1:0`, for models that still offer
  on-demand throughput in your region;
- an **application inference profile ARN** (`arn:aws:bedrock:<region>:<acct>:application-inference-profile/…`).
  Its region must be the region configured in sochub.

**IAM policy** for the identity that calls Bedrock (the deployment identity, or the tenant's role):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "bedrock:InvokeModel*",
    "Resource": [
      "arn:aws:bedrock:*::foundation-model/*",
      "arn:aws:bedrock:*:*:inference-profile/*",
      "arn:aws:bedrock:*:*:application-inference-profile/*"
    ]
  }]
}
```

The `*` region on `foundation-model` matters: an inference profile routes requests to other regions,
and AWS checks the permission on the foundation model **in each region the profile can use**
(`global.` profiles too). Scope it down to specific model/profile ARNs if you like, but keep every
destination region.

**First use of a model in an account** (AWS enables most models on first call):

- **Anthropic models**: someone must submit the one-time *use case details* form first (Bedrock
  console → Model catalog → an Anthropic model, or the `PutUseCaseForModelAccess` API). Until it is
  approved, calls return `AccessDeniedException`.
- **Models sold through AWS Marketplace** (most third-party models): the first call subscribes the
  account, so the identity making it needs `aws-marketplace:Subscribe`,
  `aws-marketplace:Unsubscribe` and `aws-marketplace:ViewSubscriptions`, or someone else must call the
  model once (for example in the Bedrock playground). Later calls don't need these permissions. It can
  take a few minutes to settle.

**Common Bedrock errors** (shown to admins by **Test connection**):

| Error | Fix |
|---|---|
| `ValidationException` mentioning *on-demand throughput isn't supported* | Use the model's **inference profile id** (`us.…`, `eu.…`, `global.…`) instead of the base model id. |
| `AccessDeniedException` | Missing IAM permission (often the foundation model in another region, see above), the Anthropic use-case form isn't done, or the Marketplace subscription hasn't completed. |
| `ResourceNotFoundException` / model identifier is invalid | Typo, or the model/profile isn't offered in the configured region. |
| `ThrottlingException` | Account quota for that model; request an increase or use a cross-region profile. |
| `Bedrock role assumption failed: AccessDenied` | Trust policy principal or External ID doesn't match, or the server identity lacks `sts:AssumeRole` on the role. |
| Temperature errors | Handled automatically: sochub retries without `temperature` for models that reject it. |

### Tenant overrides

Tenant admins configure a provider under **Integrations → AI provider**
(`GET`/`PUT`/`DELETE /api/v1/ai/config`; test with `POST /api/v1/ai/config/test`).

- Credentials are encrypted at rest (see [Encryption at rest](#encryption-at-rest-and-key-rotation)) and are write-only: the
  API only reports which secret fields are set. Leaving a secret blank on save
  keeps the stored value. Switching provider drops the stored secrets.
- Tenant Vertex needs a service-account JSON key. Tenant Bedrock uses either
  **role** mode (assume a role, below) or **keys** mode (stored access keys).
  Tenants can't use the server's own credential chain.
- If the encryption key is lost (`SECRET_KEY` changed without `ENCRYPTION_KEY` set, or `ENCRYPTION_KEY` changed without keeping the old one in `ENCRYPTION_KEYS_PREVIOUS`), stored credentials can't be decrypted. AI is then
  unavailable for that tenant until an admin re-enters the credentials.
- With `AI_ALLOW_TENANT_OVERRIDE=false`, the deployment provider is used for
  everyone. Saving (`PUT`) and testing an unsaved config (`POST .../test` with a
  body) return `403`. An existing tenant row is ignored but not deleted.
- Changes apply within about 60 seconds in other backend and worker processes
  (per-process cache).

**No fallback.** When a tenant config is enabled but fails (bad key, endpoint
down, AssumeRole denied, undecryptable credentials), the call fails. It never
falls back to the deployment provider, so tenant case data is never sent to a
provider the tenant didn't choose.

**Errors.** Users only see the error type, e.g. *"AI Assistant unavailable
(AuthenticationError). Ask an admin to check the AI provider settings."* The
full reason, with secrets scrubbed, is shown only to admins in **Test connection**.

#### Bedrock assume-role setup

1. In **Integrations → AI provider**, pick Bedrock and **role** mode, then save.
   The first save in role mode generates the tenant's **External ID**. The card
   shows it with the server's AWS principal. That principal is shown as an IAM
   role ARN (`arn:aws:iam::<acct>:role/<name>`). A role path is not preserved, so
   correct the ARN if your role has one. The config stays disabled until a role
   ARN is set.
2. In the tenant's AWS account, create a role with this trust policy:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "AWS": "<server principal ARN>" },
       "Action": "sts:AssumeRole",
       "Condition": { "StringEquals": { "sts:ExternalId": "<External ID>" } }
     }]
   }
   ```

3. Give the role the [Bedrock IAM policy](#bedrock-permissions-and-model-access) (`bedrock:InvokeModel*`
   on foundation models in every region, inference profiles and application inference profiles), and
   check the model's first-use requirements in that section.
4. The server's own identity needs `sts:AssumeRole` on that role. Paste the role
   ARN, save, and run **Test connection**.

The server assumes the role (1-hour sessions, session name
`sochub-tenant-<id>`) and caches the credentials until 5 minutes before they
expire.

#### Tenant base URLs (SSRF guard)

For tenant `ollama` and `openai_compatible` configs, `api_base` goes through the
same outbound guard as workflow HTTP nodes, both when it is saved and on every
call. A host that resolves to a private, loopback, link-local, CGNAT or reserved
address is rejected. A host on the tenant's **HTTP allowlist** (Integrations) may
resolve to a private address only when the platform sets
`WORKFLOW_ALLOW_PRIVATE_ALLOWLIST=true`; loopback, link-local and metadata
addresses are refused even for allowlisted hosts. An `api_base` that carries an
API key must be `https://` ("secrets are only sent over https").

For an `http://` URL, the call connects to the IP that was vetted,
so a second DNS answer can't rebind it to an internal address. `https://` keeps
its hostname, because TLS certificate verification already defeats rebinding.
The deployment default (env vars) is trusted and is not checked.

Redirects are refused. Tenant calls to these endpoints never follow a 3xx
response, because the redirect target would skip the guard. The call fails
with "AI endpoint redirect refused". Point `api_base` at the final URL.

### Privacy and logging

- LiteLLM is locked down. Telemetry is off, all callbacks are cleared, and
  message logging is off. `LITELLM_LOCAL_MODEL_COST_MAP=True` makes it use its
  bundled model cost map instead of fetching one from GitHub. Prompts go only
  to the configured provider.
- Each call logs one `ai_call` line with provider, model, source, tenant,
  duration, outcome and, on failure, the exception type and HTTP status.
  Prompts, responses, error text and secrets are never logged.

### Untrusted text, answer cache and background calls

- Case, alert and artifact text sent to the model is wrapped in
  `<data-…>` tags, and a system rule tells the model to treat it as data
  only. The tag is an HMAC of the content under `SECRET_KEY`, so the person
  who wrote the content can't close it early.
- Answers are cached in Redis for 10 minutes. The cache key is a hash of
  the tenant, provider, model, options and the full prompt, so any change
  to the case gives a new key. Errors are not cached. When the same prompt
  is already in flight, for example two analysts opening the same case,
  the second caller waits for the first answer. Cached answers are case
  data at rest in Redis for up to 10 minutes.
- With a local Ollama, the worker (triage, workflows) runs at most one LLM
  call per Ollama endpoint at a time. Interactive copilot requests skip
  that queue, so they wait behind one background call at most, not the
  whole backlog. Cloud providers aren't limited.
- If Redis is unreachable, calls go straight to the provider.
- Re-running AI triage while a run for the case is still pending returns
  that run instead of starting a new one.

## Security briefs

Off until an organization admin turns it on (**Settings -> Security briefs**); see
[features.md](features.md#security-briefs). The beat schedule entry `fetch-briefs` (every 30 minutes) needs the
default-queue worker and makes no outbound call while no organization has the feature on.

| Variable | Description | Default |
|---|---|---|
| `BRIEFS_CENTRAL_FEED_URL` | The sochub-run VulnDigest briefs feed (RSS/Atom: exploited and notable vulnerabilities, with indicators) offered to every organization as the built-in source "VulnDigest briefs". Empty string = no central feed. A feed that does not answer is recorded on the source (visible to admins on the Sources tab), not logged as an error | `https://vulndigest.sochub.io/briefs.xml` |

The daily cap (`BRIEFS_DAILY_CAP`, 40 AI briefs per organization per UTC day) is a constant in
`backend/app/services/briefs.py` for now, next to the other limits (fetch interval, 90-day retention, response
size, 20 own sources per organization). The deployment needs outbound https to `sochub.io`, `www.cisa.gov` and to
any feed an admin adds.

## Threat-intel enrichment

sochub can look up IOCs and artifacts in public threat-intelligence services and
show the verdicts on the IOC/artifact. It is configured per tenant by a tenant
admin in **Integrations -> Threat intel** (API: `GET/PUT/DELETE /api/v1/enrichment/config`,
`POST /api/v1/enrichment/config/test`).

**Sources and keys**

| Source | Covers | Key |
|---|---|---|
| VirusTotal | IP, domain, URL, file hash | VirusTotal API key |
| URLhaus | IP, domain, URL, file hash | free abuse.ch Auth-Key (auth.abuse.ch) |
| ThreatFox | IP, domain, URL, file hash | the same abuse.ch Auth-Key |
| RDAP | IP, domain | none |
| crt.sh | domain | none |

A source without its key is simply not run. Keys are stored encrypted, are
write-only (responses only say whether a key is set) and are never logged. Each
source can be switched off individually. Only lookups are made: nothing is ever
uploaded (no files, no submissions).

**Settings** (defaults in brackets)

- `auto_max_tlp` [`green`]: automatic lookups run for indicators up to this TLP
  (`none`, `white`, `green`, `amber`, `red`; `none` disables automatic lookups).
- `artifact_tlp` [`amber`]: artifacts have no TLP of their own and are treated as
  this TLP. With the defaults artifacts are therefore not looked up automatically.
- `cache_ttl_hours` [24, 1-720]: a fresh `ok`/`not_found` result is reused instead
  of calling the source again. Manual runs bypass the cache.
- `vt_per_minute` [4] and `vt_per_day` [500]: VirusTotal limits. The defaults are
  the VirusTotal free tier (4 requests/minute, 500/day); raise them only with a paid key.
- `internal_domains` [none]: domains (and their subdomains) that are never sent out.
- `sources`: per-source on/off switches.

Saving the Threat intel card saves the **full configuration**. Through the API, a
`PUT` merges the fields sent: any field left out keeps its stored value (or its
default when nothing is stored yet). Keys are kept unless you send a new one or a
`clear_*` flag.

**Rate limits.** Counted per tenant in Redis and shared by all workers, except
crt.sh, which is limited globally. VirusTotal uses the two limits above; URLhaus and
ThreatFox 60/minute; RDAP 30/minute; crt.sh 1 per 5 seconds. Over the limit, a
lookup is retried later with a delay (shown as pending); if the wait would be an hour
or more (VirusTotal daily quota) or retries are exhausted, the result is `rate_limited`.

**TLP rules**

- Automatic lookups happen when an IOC or artifact is created, and when its value,
  type or (for IOCs) TLP changes. This applies in every process (API, worker and
  scripts), but only if the TLP is at or below `auto_max_tlp`.
- A manual **Enrich** run (`POST /api/v1/enrichment/{ioc|artifact}/{id}/run`,
  analyst or above) works on any TLP, but anything other than white or green needs
  explicit confirmation (`{"confirm": true}`; the API answers `409` otherwise).

**What is never sent out.** These values are marked `skipped` and no source is called:

- private, reserved, loopback, link-local and multicast IPs, including shorthand
  or hex forms inside URLs (`127.1`, `0x7f.1`, `2130706433`);
- single-label hosts such as `localhost` or `intranet`;
- special-use and private-use names, as a domain or URL host: anything ending in
  `.local`, `.localhost`, `.internal`, `.lan`, `.home.arpa`, `.corp`, `.intranet`,
  `.test`, `.invalid` or `.example` (`example.com` itself is a normal domain);
- anything under `internal_domains`, whether it is a domain or the host of a URL;
- an IP address stored as a "domain" (not enrichable).

**RDAP redirects.** RDAP goes through the rdap.org redirector. Up to 3 redirects are
followed; each must be `https` and pass the same internal-address check, and TLS
verification protects the hostname.

**Kill switch.** `ENRICHMENT_ENABLED=false` (environment, default `true`) stops new
enqueues (automatic and manual), tasks already queued and pending retries: the worker
task does nothing, and a manual run answers `503`. Restart the backend and the worker
after changing it. The seed script (`app.scripts.seed_incidents`) always runs with
enrichment off.

**Logging.** One `ti_lookup tenant=.. source=.. type=.. outcome=.. duration_ms=..`
line per source per lookup, and one `ti_config` line per config save, test or delete.
Indicator values, keys and response bodies are never logged.

## Evidence attachments

Analysts can attach files (logs, screenshots, samples) to a case from its **Evidence**
tab. Files live outside the database, in local disk or S3; the database only holds
metadata (name, size, SHA-256, flags).

**Settings** (environment; `docker-compose.yml` passes them to backend and worker)

| Variable | Description | Default |
|---|---|---|
| `STORAGE_BACKEND` | `local` or `s3` | `local` |
| `STORAGE_LOCAL_PATH` | Root directory for `local` storage. Fixed to `/data/attachments` in `docker-compose.yml` | `/data/attachments` |
| `S3_BUCKET` | Bucket name. Required when `STORAGE_BACKEND=s3` (the backend refuses to boot without it, in every environment) | unset |
| `S3_REGION` | Region (optional) | unset |
| `S3_ENDPOINT_URL` | Custom endpoint for S3-compatible stores (optional) | unset |
| `S3_PREFIX` | Prefix prepended to every object key | empty |
| `S3_SSE` | Server-side encryption requested on upload: `AES256`, `aws:kms` (the bucket's default KMS key) or `none` (send no header; many S3-compatible stores reject it). Unset: `AES256` without `S3_ENDPOINT_URL` (AWS), `none` with it | unset |
| `MAX_UPLOAD_MB` | Maximum size of one upload, 1-5120 | `100` |

**Local storage and backups.** Files are kept in the `attachments_data` Docker volume,
mounted at `/data/attachments` in the backend and worker. **Back this volume up**
together with the database: the database rows point at objects that exist only there.
Files are written with mode 0600 (opened with `O_EXCL|O_NOFOLLOW`) and directories
0700. Each file is first written to a `.part` file and atomically renamed on completion.
The storage root is strict: a key can never resolve outside it.

**S3.** Credentials come from the standard AWS chain (environment, shared config, then
an IAM role); prefer an IAM role. No keys are configured in sochub. Uploads to AWS are sent
with server-side encryption (`AES256` by default, see `S3_SSE`).

**Upload size limit.** It is enforced twice: by nginx (`client_max_body_size` follows
`MAX_UPLOAD_MB`, so set the variable once and recreate the frontend container) and again
by the backend while it streams the body (`413` when exceeded). Empty files are rejected
(`422`). The large limit applies only to the upload endpoint
(`/api/v1/cases/{id}/attachments`); every other API route keeps nginx's default 1 MB.

**Upload pipeline**

- The file name is sanitised: basename only (any directory part dropped), C0/C1 control
  characters and bidi controls stripped, trimmed to 255 UTF-8 bytes; a name that is empty
  or made only of dots becomes `attachment`.
- The client `content_type` is kept only if it is a valid printable-ASCII media type;
  otherwise it is stored empty.
- Each upload adds a SHA-256 `file_hash` artifact to the case, plus a timeline event.
  Artifacts have no TLP of their own, so they follow the threat-intel rules: they are
  treated as `artifact_tlp` (default amber) and are not looked up automatically with the
  defaults. See [Threat-intel enrichment](#threat-intel-enrichment).

**Malicious samples.** Tick "malicious sample" on upload and the file is stored as an
AES-encrypted ZIP with the password `infected`; the download is named `<name>.zip`. The
hash recorded is that of the original file.

**Plaintext temp files.** Uploads pass through the backend container's temp directory
(`TMPDIR`, else `/tmp`) in plaintext before they are stored:

- The web framework (Starlette) buffers **any** upload larger than 1 MB in the temp
  directory for the whole request.
- While zipping, a malicious sample larger than 8 MB is also spooled there (mode 0600).
- With S3 storage, any upload larger than 8 MB is also spooled there before the
  multipart upload.

Malicious samples are therefore plaintext in temp until they are zipped and stored; the
files are removed when the request ends. Host antivirus may quarantine them, and an upload
that fails that way fails cleanly (error, no row, no stored object). Add an antivirus
exclusion for the backend container's temp directory.

**Temp space must fit `MAX_UPLOAD_MB`.** Each in-flight upload can occupy up to `MAX_UPLOAD_MB` in the temp
directory. A `tmpfs` there counts against the container's memory limit, so concurrent large uploads would
get it OOM-killed. `docker-compose.prod.yml` therefore points `TMPDIR` at `/var/tmp` on a disk-backed volume
(`backend_tmp`) and caps the `/tmp` tmpfs at 64 MB; keep (concurrent uploads) x `MAX_UPLOAD_MB` of free disk
there. The Helm chart's `/tmp` is a disk-backed `emptyDir`, so it counts against node ephemeral storage.

**Downloads.** Every response is `application/octet-stream` with
`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`,
`Content-Security-Policy: sandbox`, `Cache-Control: no-store` and `X-Content-SHA256`.
The stored object is checked before the download is audited: if it is missing, the
answer is `500 Attachment content unavailable` and no audit row is written. The download
audit row is written before streaming starts, so it means "download started", not
"download completed". The UI buffers the whole file in browser memory (as a Blob) before
saving it, so very large downloads are limited by the browser's memory.

**Auditing.** Uploads, downloads and deletes are audited, each with the file name,
SHA-256, malicious flag and case id. Attachment audit events are stored under the
attachment, not the case: read them at `/api/v1/audit-logs/attachment/{id}`. They do not
appear in the case's Audit tab (the case timeline does show uploads and deletes).

**Soft delete.** Deleting an attachment (analyst or above) marks it deleted, adds a
timeline event and writes a `delete` audit row, but the stored object is kept. The delete
is atomic: if two requests race, one gets `204` and the other `404`, and only one is
audited. Deleted attachments disappear from the list; only admins can list them
(`?include_deleted=true`).

**Deleting a tenant** does not remove its stored objects (under `tenants/{id}/` in the
storage root or bucket). Operators must purge them by hand.

**Logging.** One line per operation:
`attachment <op> tenant= case= id= size= malicious= outcome=`, where `<op>` is
`upload`, `download` or `delete` and `outcome` is one of `ok`, `too_large`, `empty`,
`error`, `missing`, `not_found`. File names, contents and storage keys are never logged.

## Incident reports

Each case has a **Report** tab. It holds an executive summary, impact, lessons learned and a TLP marking, shows the
case's incident milestones, and exports the case as a PDF or JSON file.

**PDF engine.** PDFs are rendered with `weasyprint==70.0` (in `requirements.txt`). WeasyPrint needs these Debian
runtime packages, which `backend/Dockerfile` installs: `libpango-1.0-0`, `libpangoft2-1.0-0`, `libharfbuzz0b`,
`libharfbuzz-subset0` and `shared-mime-info`. If you build your own image, install the same packages.

| Variable | Default | Range | Meaning |
|---|---|---|---|
| `REPORT_RENDER_TIMEOUT_SECONDS` | `60` | 5-600 | Longest a PDF export may wait for the render slot, and then for the render itself. On timeout the API returns **504**. |

**One render at a time.** At most one PDF render runs per process, off the event loop. The slot is held until the
render thread has actually finished, even after a timeout, because a thread can't be cancelled. A caller can wait
about twice the timeout in the worst case (once for the slot, once for the render).

**No network, embedded fonts.** Rendering never fetches anything. Every URL that is not a `data:` URL is blocked, so
case content (IOC values, notes) can't make the server request a remote resource. The fonts (IBM Plex Sans and
Roboto Mono, SIL OFL) ship with the app and are embedded as data URLs. WeasyPrint and fontTools logging is silenced
so case content never reaches the logs. Report endpoints log only ids, format, full/key mode and outcome. They
never log narrative text, IOC values or file contents.

**TLP.** The export marking is CLEAR, GREEN, AMBER or RED, shown in the FIRST TLP 2.0 colours (white text on RED,
black text on the others). A report is never marked below the highest TLP of the case's IOCs. Saving the report or
exporting with a lower value returns **422** (`TLP must be at least <LABEL>`). New reports default to AMBER. The
floor is enforced on the server, so the UI limits are not the only guard. IOC TLP values are normalised when they
are saved (case-insensitive, an optional `TLP:` prefix is dropped, `clear` is stored as `white`); any other value is
rejected with 422. When computing the floor, older stored values are normalised the same way, and a value that is
not a TLP counts as RED (fail closed).

**Content rules.**
- Defanging (`hxxp`, `[.]`, `[@]`) applies to the PDF only. JSON carries raw values.
- URL userinfo (`user:pass@`) is stripped in both PDF and JSON, including URLs inside timeline event text (for
  example "Added artifact: http://user:pass@host/…" or a URL pasted into a comment). This also covers the
  timeline chart and the AI draft prompt. In the PDF, URLs in timeline text are defanged as well. Known
  limitation: a password that itself contains `#` or `?` may be only partly stripped.
- Timeline event text is capped at 300 characters, in both the PDF and the JSON.
- Milestones (first seen, detected, contained, recovered) are the **case's** milestones
  (`PUT /api/v1/cases/{id}/milestones`), shared with the Incident at a glance strip: a declared time when set,
  otherwise a computed value (earliest IOC or alert, case creation, latest completed containment task, case
  resolution). Time to detect, contain and recover (TTD/TTC/TTR) come from them. If milestones are out of order,
  the affected duration shows as "unknown" with a warning; a save that introduces an inversion is rejected with
  422. Report milestone overrides saved before this change were copied onto their cases by the migration; the
  report's `PUT` no longer accepts milestone fields (they are ignored).
- The **key** report includes evidence uploads and deletions (chain of custody). The **full** report adds the
  complete timeline and the audit trail.
- Large cases are truncated in the PDF (500 timeline events, 1000 IOCs, 1000 evidence files, 2000 audit rows,
  1000 tasks per actions phase and 1000 outstanding tasks) and the report says so. JSON is not truncated by those limits.

**Export audit trail.** Every export writes an `export_report` audit entry (case id, user, format, full/key, TLP,
size and the **SHA-256** of the exact bytes). The same hash is returned in the `X-Content-SHA256` response
header. To verify a file you were given against the audit entry:

```bash
sha256sum case-0042-report-TLP-AMBER-20261002.pdf   # compare with the audit entry / X-Content-SHA256
```

Only analysts and admins can export; viewers can read the report tab but get 403 on export, save and draft.

**AI drafting is never saved automatically.** "Draft with AI" fills the three text fields in the form only.
Nothing is stored until the analyst reviews and saves. The prompt contains structured case data: case fields,
milestones, timeline text, IOC values (**including TLP:RED IOCs**), user emails, completed and outstanding tasks,
and evidence file names and hashes. It never contains file contents or the existing narrative text. Draft
requests return 409 when no AI provider is configured and 503 when the provider fails.

The prompt is size-bounded. It holds the first 100 and the last 100 timeline events, the first 200 IOCs
(malicious first), at most 200 completed tasks (all phases together), 200 outstanding tasks and 200 evidence
files. When something is dropped, the input carries a `truncated` object with the dropped counts per section.
If the case data is still over 60,000 characters, the timeline and IOC caps are halved until it fits (and then
the task and evidence caps).

> **Warning:** if the tenant's AI provider is external (OpenAI, Anthropic, Gemini, Bedrock, etc.), drafting sends
> that case data, including TLP:RED IOC values, to that provider. If you can't allow that, leave AI unconfigured
> for the tenant (a local Ollama stays on your network) or don't use drafting. See
> [AI provider](#ai-provider).

## Workflow secrets

Store API tokens once per tenant and reference them from workflow HTTP nodes
instead of pasting them into the graph. Tenant admins manage them in
**Integrations -> Secrets** (API: `/api/v1/secrets`).

**Model.** A secret has a name (`^[A-Z][A-Z0-9_]{1,63}$`), a value (max 8 KB),
an optional description and a list of **allowed hosts**. The value is encrypted at
rest ([Encryption at rest](#encryption-at-rest-and-key-rotation)). As with the AI credentials, if the
encryption key is lost you must re-enter the values. Values are write-only: no endpoint ever returns them. Create,
update and delete are audit-logged with names and changed field names, never
values. Deleting a secret that workflows still reference returns `409` with the
list of workflows, unless you pass `?force=true`.

**Allowed hosts.** A secret is only ever sent to hosts that match its list (up to
50 entries). An entry is either an exact hostname (`api.example.com`) or a
wildcard `*.example.com`, which matches subdomains but not `example.com` itself.
Patterns are lowercase, with no port, scheme or path. A bare single-label or IP
entry is accepted only if it is already on the tenant's HTTP allowlist (only
possible for allowlists saved before allowlist entries were validated). That rule
applies when an entry is added: when you edit a secret, entries that were already
in its list are kept even if they have since left the allowlist. The check runs at
send time against the final hostname and fails closed on anything malformed. A
secret with an empty list is never sent anywhere. The SSRF guard and the tenant
HTTP allowlist still apply on top.

**HTTPS only.** A request that carries a secret (in the URL, headers, body, or
via `auth`), and every OAuth token request, must use `https://`, allowlisted host
or not. Otherwise the step fails with "secrets are only sent over https".

**Using a secret.** Write `{{ secrets.NAME }}`, for example the header
`Authorization: Bearer {{ secrets.VT_API_KEY }}`. The node editor has an
"Insert secret" picker. Secrets can only be inserted, not transformed. The rules
are checked on the template's syntax tree, so the word "secrets" in text or string
literals, and data fields such as `alert.payload.secrets.id`, are not affected.
`secrets.NAME` must be output directly by `{{ }}`, either alone or as an operand
of `~` concatenation (`{{ 'Basic ' ~ secrets.X }}`, `{{ case.id|string ~ secrets.X }}`).
The following are all rejected:

- `secrets['X']`;
- filters, tests or method calls on a secret;
- comparisons, arithmetic or `if`-expressions;
- a secret used in a `{% set %}`, `{% if %}`, `{% for %}` or `{% with %}` expression, or inside
  macro, call, filter, set or `{% block %}` bodies (outputting a secret inside an `{% if %}` or
  `{% for %}` body is fine).

Secrets are allowed only in these parts of an `http_request` node:

- the URL path and query (values are percent-encoded on substitution);
- header values;
- body string values.

**When the rules are checked.**

- *Save time:* syntax, location and names. A secret in header names, body keys,
  trigger filters, conditions, `for_each` items or any other node type is
  rejected, as is an unknown or invalid name.
- *Run time:* the URL position. A secret in the URL scheme, host, port or
  credentials fails the step. Run time also enforces the HTTPS and allowed-hosts
  rules, and requires that a secret used in a header has no line breaks, control
  characters, leading/trailing whitespace or non-ASCII characters.
- *Other node types:* if such a template ever reached run time, it would only
  render inert placeholder text. Only the HTTP node resolves secrets.

**Placeholder and redaction.** The template context never holds the real value.
`{{ secrets.NAME }}` renders to `⟦secret:NAME#<16 hex>⟧`, and that placeholder is
what the run history stores (`workflow_run_steps.input`). Every step render gets
a fresh nonce, including retries. At send time, a placeholder is resolved only if
both of these hold:

- it carries the current render's nonce;
- its name was actually referenced by `secrets.NAME` in that render.

Placeholder-looking text that arrives in alert or case data therefore stays inert
literal text. So does text a template builds by rewriting one placeholder into
another name. The real value is substituted at the last moment, after the SSRF
check. The stored response has every occurrence of the value replaced by `••••`,
in outputs and error messages. That covers the raw value and its percent-encoded
(`quote`/`quote_plus`) and JSON-escaped forms. Once a secret has been used,
transport errors are reported generically (`request failed: <ExceptionType>`,
with the URL hidden). Each use is logged with names, host and outcome only, and
updates `last_used_at` without changing `updated_at`. The `httpx`/`httpcore`
loggers are pinned to `WARNING`, so request URLs are never logged.

**Dry runs.** In a dry run, HTTP nodes are simulated and secrets are not resolved.
The exception is an `http_request` node with **execute in dry run** enabled: it
really sends the request, so it resolves real secrets. Allowed hosts and the HTTPS
rule still apply. Use that option only for read-only lookups.

**Scan and convert (existing workflows).** When workflows hold what looks like a
literal credential, admins see a banner in **Workflows**: "N workflows contain
plaintext credentials — move them to Secrets", with **Review** and **Dismiss**
buttons. The scan looks at `http_request` nodes with a literal host, in these
places:

- headers `Authorization`, `X-API-Key`, `Api-Key`, `ApiKey`, `X-Auth-Token`,
  `X-ApiKey` and `Private-Token`;
- URL query keys `apikey`, `api_key`, `key`, `token` and `access_token`.

**Review** opens a dialog. Pick the secret names and convert per workflow. Each
value becomes a secret allowed only for that node's host, and the node is
rewritten to `{{ secrets.NAME }}` as a new workflow version. An `Authorization`
`Bearer`/`Token` prefix is kept. Conversion is atomic. An existing secret with the
same name is reused only if it has the same value **and** its allowed hosts
already cover the host. Otherwise convert returns `409`, and it also returns `409`
if the existing value can't be decrypted. Convert never widens a secret's hosts.

Some findings have a host that can't be a secret host pattern, such as
`localhost` or an IP that is not on the allowlist. These are listed but disabled,
with the reason "add the host to the tenant HTTP allowlist to convert".

**Move to secret.** In the node editor, a literal credential header shows a
**Move to secret** button (admins only). It opens the new-secret dialog,
prefilled with the value and the node's host. Saving the dialog creates the secret
and rewrites that header in the editor. The workflow itself is not saved until the
admin saves it. Unlike convert, it does not reuse an existing secret and
does not run the reuse host check. A name that already exists is a `409`.

**Roles.** Tenant admins manage secrets and run scan/convert. Analysts and above
can list names, descriptions and allowed hosts through `GET /secrets/names`, for
the picker. Viewers have no access. Validation errors from the secrets API never
echo the submitted input.

**Limitations.**

- HTTP request nodes only; no other node type can read a secret.
- Insert-only: no transforms, so a template cannot base64-encode or HMAC a secret.
- Redaction is exact-substring over the raw, URL-encoded and JSON-escaped forms.
  It does not catch a value that is echoed back base64-, hex- or HTML-encoded,
  truncated or split. Allowed hosts are the main defense: only send secrets to
  endpoints you trust not to reflect them.
- Historical runs are not rewritten. Runs created before a credential was
  converted keep the plaintext in their stored step input, and their
  `workflow_runs.graph_snapshot` may also contain it. Rotate the credential at the
  provider.

**Purging old plaintext from run history.** This is destructive, so take a backup
first (`pg_dump -t workflow_run_steps -t workflow_runs ...`). Scope the purge to
one workflow and one node by explicit id, and check the row count before you
change anything:

```sql
-- Review first
SELECT count(*) FROM workflow_run_steps
WHERE run_id IN (SELECT id FROM workflow_runs WHERE workflow_id = 42 AND tenant_id = 7)
  AND node_id = 'call_api';   -- the http node that held the credential

-- Then blank the stored request/response/error of just those steps
UPDATE workflow_run_steps
SET input = NULL, output = NULL, error = NULL
WHERE run_id IN (SELECT id FROM workflow_runs WHERE workflow_id = 42 AND tenant_id = 7)
  AND node_id = 'call_api';
```

`workflow_runs.graph_snapshot` is `NOT NULL`, so you cannot null it out. To remove
the plaintext from those runs' snapshots, rewrite the JSON (replace the literal in
that node's config) with an explicit `WHERE id IN (...)`, or leave it and rely on
rotating the credential.

## Notifications and @mentions

Analysts pull teammates into a case with `@mentions` in comments and hear about activity on
cases they own or follow. Everything lands in the in-app bell and `/notifications` page; mentions and
assignments are also sent out of band.

### Who is notified of what

| Event | Recipients | Type |
|---|---|---|
| Comment mentions a user | The mentioned users (not the author) | `mention` |
| New comment | Owner and followers, except the author and anyone already mentioned | `comment` |
| Case assigned / created with an owner | The new owner (not if they did it themselves) | `assigned` |
| Status change | Owner and followers, except the actor | `status_change` |
| Severity change | Owner and followers, except the actor | `severity_change` |
| SLA breach | Owner and followers | `sla_breach` |

The actor never notifies themselves. Recipients must currently be members of the case's tenant and
active: deactivated users are never mentioned or notified. Viewers can follow and be notified. Notification
text is a fixed template (actor name, case number); comment text is never copied into a notification.
A failure while writing notifications is logged and never blocks the comment or case change.

### Mentions

- Only case comments (`comment` timeline entries) carry mentions. The composer autocompletes active members
  of the tenant (analyst or above) and stores a token `@[Name](user:42)`.
- The server validates each token against the tenant's active members and rewrites the display name to the
  user's real name. Foreign, deactivated or malformed tokens stay inert text and notify no one.
- At most 50 distinct mentions are honoured per comment; ids beyond int4 are ignored.
- Workflow and automation notes never mention anyone, but they do send `comment` notifications to the
  case owner and followers ("Automation commented on case #N").
- Editing a comment notifies only users newly mentioned in the edit.
- Timeline entries can be edited or deleted only by their author (analyst or above) or by a tenant/super
  admin; viewers never can.

### Following

- The case owner always follows the case. Unfollowing as owner removes only the explicit follower row;
  owner notifications continue.
- Commenting, being mentioned, or being assigned makes you a follower. Anyone with read access can
  follow or unfollow from the case header (`GET/PUT/DELETE /cases/{id}/follow`).
- An admin who edits someone else's comment becomes a follower of the case.
- When the owner changes, the new owner gets only the `assigned` notification, not a duplicate
  status/severity notification from the same update.
- A super admin without a membership in the tenant can follow a case but is never notified (recipients
  must be tenant members).
- Cases created through the Copilot go through the same path as the API: the owner follows and
  auto-triage runs.

### External delivery

Only `mention`, `assigned` and `sla_breach` notifications leave the app, after the transaction commits, through the
`deliver_notifications_task` Celery task (ids only).

1. If the tenant has an active Slack integration, the user is found by their email in that Slack workspace
   and sent a DM. The message is a case card (severity, status, owner and action buttons) with a link.
2. If there is no Slack integration, or the lookup/post fails permanently (for example the email is not in
   Slack), an email is sent when SMTP is configured (see [Email](#email-optional--invitations-work-without-it)).
   Subject is the summary; the body is summary, case title and link.
3. Otherwise nothing is sent; the in-app notification stands.

Links are `{FRONTEND_URL}/cases/{id}` (default `http://localhost:80`; set `FRONTEND_URL` in production).
Comment text is never sent. At most one external message per user per case per 5 minutes is sent
(Redis key `notif:ext:{user}:{case}`, 300 s). Transient failures (network, Slack rate limit, 5xx) retry up to
3 times with backoff of 30 s, 60 s, 120 s. Logs hold ids and outcomes only, never message text or addresses.

### Retention

A daily task (`prune_notifications`) deletes read notifications older than 90 days and any notification
older than 180 days.

### SLA breach email

The existing SLA breach email to the case owner and admins is unchanged and still sent; the `sla_breach`
in-app notification is additional.

## Email (optional — invitations work without it)

`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM_EMAIL`. When
unset, invitation links are returned in the API/UI instead of emailed.

## Ticketing (Jira, HaloPSA, ConnectWise)

Configured per organization by an admin in **Settings → Integrations → Ticketing / PSA**, not by environment
variables. The old `JIRA_URL`, `JIRA_USER` and `JIRA_API_TOKEN` are ignored (still accepted so an existing
`.env` loads). Requests go through the same outbound guard as workflow HTTP calls: https only, and a private
address only when the host is on the tenant's HTTP allowlist and `WORKFLOW_ALLOW_PRIVATE_ALLOWLIST` is set.
The sync job runs every 5 minutes on the Celery beat (`sync-tickets`).

## Profile and two-factor authentication

### Profile

Every user has a **Profile** page (avatar menu in the sidebar) with: full name, job
title, time zone (an IANA name, used to display dates), a photo, password change and
two-factor authentication. Email is read-only.

**Photo.** PNG, JPEG or WebP, at most **2 MB**. The server decodes and **re-encodes**
every upload as a 256x256 WEBP, so EXIF/ICC metadata is stripped and nothing the
client sent is stored as-is. Anyone who shares at least one tenant with the user can
see their photo (assignees, mentions, member lists); super admins can see all. Others
get a 404. nginx allows request bodies up to **3 MB** on the avatar path
(`/api/v1/users/me/avatar`) so the app returns the friendly error rather than a
bare 413. Other users may see a replaced photo up to 5 minutes late (browser cache).

**Password change.** Requires the **current password** (throttled with the login
limits, in its own `pwd:` counters). The
new password follows the normal policy. On success all of the user's **other sessions
are signed out** and this session gets a fresh token. Accounts created through SSO
have no sochub password (`has_password` is false): they cannot change one here, and
cannot turn two-factor off themselves (an admin resets it instead).

### Two-factor authentication (TOTP)

Users enrol under **Profile → Two-factor authentication**: scan the QR code (or type
the key) into an authenticator app, then enter the 6-digit code **and their current
password** to turn it on. (Accounts without a sochub password — created through SSO —
don't see "Turn on": their identity provider handles two-factor.) After that,
password login returns a short-lived challenge and a second step
(`POST /api/v1/auth/login/mfa`) exchanges challenge + code for the access token.
A challenge is valid for 5 minutes and is **single use**: once it has produced a
session it is spent (tracked in Redis), and reusing it returns
`401 Login expired — sign in again`.

- Codes are standard TOTP (RFC 6238: SHA-1, 30 s, 6 digits, one step of clock drift
  accepted). Each code is **single use** (replays are rejected for the validity
  window, tracked in Redis).
- Failed code attempts are limited to **5 per 15 minutes per account** by a
  dedicated per-account MFA throttle (Redis keys under `mfa:attempts:`, separate
  from the login `login:attempts:` and password-check `pwd:attempts:` counters, so
  login attempts can never consume or lock another account's MFA budget). After
  that the endpoint returns 429 with `Retry-After`.
- Turning two-factor off needs the **current password and a valid code**.
- There are **no backup codes**. Recovery is an admin reset (below).
- The secret is stored encrypted; it is shown only once, during setup.
- **SSO logins skip sochub two-factor** — the identity provider is trusted to
  enforce its own MFA. Two-factor applies to password sign-in only. Because a
  tenant's admins control its IdP, a tenant's SSO only signs in accounts that
  belong to **that tenant alone**: it refuses **super admins**, users who are also
  members of **another tenant**, and existing users who are **not a member** of the
  tenant (it never adds a membership to an existing account). Those users sign in
  with their password (and two-factor). Auto-provisioning only creates **new**
  users. Accounts created by SSO have no sochub password, so they can't be added
  to another tenant (inviting one is refused with 409) — that would lock them out.

**Tenant requirement.** A tenant admin can enable **Settings → Two-factor
authentication → Require two-factor authentication** (the UI asks for confirmation
before turning it on). Members of that tenant who have not enrolled are forced to enrol at
their next password login (they get a setup-only token and the setup dialog), and
**switching into** such a tenant is blocked (`403 mfa_setup_required`) until they have
enrolled. While any tenant a user belongs to requires two-factor, the user cannot
turn it off. The Security panel shows how many members have not enrolled yet; SSO-only accounts
are not counted, since their identity provider handles two-factor.

**Admin reset.** A user who loses their device is recovered by an admin: a **tenant
admin** can reset members of the active tenant, a **super admin** can reset anyone.
The reset clears the secret and signs the user out everywhere; on next login they
enrol again (or sign in normally if no tenant requires two-factor). Limits: you
cannot reset **yourself** (use Turn off), and a tenant admin cannot reset a **super
admin** (the request returns 404). A locked-out super admin therefore needs
**another super admin** to reset them; if there is none, reset it on the server:

```bash
docker compose exec backend python -m app.scripts.reset_mfa --email <addr>
```

The script clears the user's two-factor secret, signs them out everywhere, and
prints only `MFA reset for user id N`. (`create_super_admin` does **not** touch
two-factor.)

**Key rotation.** Two-factor secrets are encrypted at rest ([Encryption at
rest](#encryption-at-rest-and-key-rotation)). Rotating `ENCRYPTION_KEY` the documented way (old value kept in
`ENCRYPTION_KEYS_PREVIOUS`) is safe. Losing the key (rotating `SECRET_KEY` while `ENCRYPTION_KEY` is unset,
or dropping an old `ENCRYPTION_KEY`) makes every stored secret unreadable, so **everyone's two-factor stops
working** (code checks return `409 MFA unavailable — contact your admin`). After a
rotation, reset affected users from **Users → Reset MFA** (any admin who can still
sign in) or with `reset_mfa` on the server, and have them enrol again.

**Super admins and tenant requirements.** Super admins are **not exempt**: they can
enter every tenant, so the requirement applies to them across all tenants.
- At login, a super admin without two-factor is forced to enrol if **any** tenant
  requires it.
- Switching into a tenant that requires two-factor (`POST /auth/switch-tenant`, and
  the `?tenant_id=` override on API requests) returns `403 mfa_setup_required`
  until they have enrolled.
- A super admin cannot turn two-factor off while any tenant requires it, and their
  profile shows it as required.

### Session revocation (`token_version`)

Every user has an integer `token_version`, embedded in each access token (`tv`) and
checked on every request. A token whose `tv` is stale is rejected with 401. The
version is bumped when the user **changes their password**, **enables or disables
two-factor**, has two-factor **reset by an admin**, or is **deactivated**. The
request that caused the change (password change, enable, disable) receives a fresh
token, so the acting session continues while all **other** sessions are revoked.
Challenge tokens carry the version too, so a half-finished login dies on any of
these changes.

## Security model

- **Two-factor** — optional TOTP per user, enforceable per tenant; see
  [Profile and two-factor authentication](#profile-and-two-factor-authentication).
- **Passwords** — Argon2 hashed; policy enforced everywhere a password is set:
  ≥12 chars with upper, lower, and a digit; common passwords rejected.
- **Alert webhook** — `POST /api/v1/alerts/webhook` is authenticated **per webhook**.
  Tenant admins create named webhooks (one per source, e.g. "Splunk") in
  **Settings → Integrations**; each has its own key, stored only as an Argon2id hash. Keys created before
  Argon2 hashing (unsalted SHA-256) no longer authenticate: those webhooks show **needs rotation**;
  use **Rotate key** (`POST /api/v1/integrations/webhooks/{id}/rotate`) and update the sending tool. The
  key is sent as the `X-API-Key` header. The key alone determines the destination tenant and
  the alert's source name.
- **Security headers** — CSP, `X-Frame-Options`, etc. on every response. HSTS comes from the frontend nginx
  and is opt-in (`HSTS_HEADER`), so plain-http test hosts are not locked out.
- **Audit log** — every mutation is recorded with tenant, actor, and change set.
- **Per-tenant SSO** — see [sso/saml-design.md](sso/saml-design.md) and [sso/oidc.md](sso/oidc.md) (login methods, OIDC).

- **Network exposure** — only nginx (port 80) listens on all interfaces; db, redis,
  ollama and the backend are bound to `127.0.0.1`.
- **Login throttling** — see below.
- **Emails** — stored trimmed and lower-cased; `users` has a UNIQUE index on
  `lower(email)`, so login, invitations and SSO are case-insensitive.

## Encryption at rest and key rotation

Stored secrets (Slack bot/app tokens and signing secrets, workflow secrets, OIDC client secrets, tenant AI
and enrichment credentials, user and guest two-factor seeds: every `*_enc` column) are encrypted with
Fernet. The key is never `SECRET_KEY` itself: it is derived with HKDF-SHA256 (label
`sochub/secret-encryption/v1`) from `ENCRYPTION_KEY`, or from `SECRET_KEY` when `ENCRYPTION_KEY` is unset.
JWTs and sessions keep using `SECRET_KEY` unchanged, so none of this signs anyone out.

Decryption accepts, in order: the current key, the `SECRET_KEY`-derived key (when `ENCRYPTION_KEY` is set),
each `ENCRYPTION_KEYS_PREVIOUS` entry, and the legacy key (SHA-256 of `SECRET_KEY`, used before key
separation). New values are always written with the current key.

**Upgrading.** Nothing to do for existing data: it keeps decrypting. To move it to the new key now, run
`docker compose exec backend python -m app.scripts.reencrypt_secrets` once the release is deployed. It
re-encrypts every `*_enc` value with the current key (idempotent, one transaction per table, logs counts
only, never values; values no key opens are reported and left unchanged, exit code 1). Don't roll back to a
release older than key separation after running it: older releases only know the legacy key.

**Separating the key from `SECRET_KEY` (recommended).** Set `ENCRYPTION_KEY`
(`python -c "import secrets; print(secrets.token_urlsafe(48))"`) on the backend, worker and slack-socket
services, restart them, then run the script. Until it has run, values written earlier still decrypt through
the `SECRET_KEY`-derived and legacy keys. After it has run, stored secrets no longer depend on `SECRET_KEY`;
`SECRET_KEY` can then be rotated (signing everyone out) without losing them.

**Rotating `ENCRYPTION_KEY`.** Put the old value in `ENCRYPTION_KEYS_PREVIOUS` (comma-separated), set the new
`ENCRYPTION_KEY`, restart backend, worker and slack-socket, run the script, and remove the old value from
`ENCRYPTION_KEYS_PREVIOUS` only after the script reports `undecryptable=0` on every table.

**Rotating `SECRET_KEY` while `ENCRYPTION_KEY` is unset.** Stored secrets were derived from the old
`SECRET_KEY`, so list the old `SECRET_KEY` value in `ENCRYPTION_KEYS_PREVIOUS` (entries go through the same
HKDF derivation): values written under HKDF(old `SECRET_KEY`) keep decrypting, and the script then moves
them to the new key. Values still in the legacy SHA-256(old `SECRET_KEY`) format (written before key
separation and never re-encrypted) are **not** recoverable that way: run the script before rotating
`SECRET_KEY`, and confirm it reports no undecryptable values.

## Login throttling

Every login attempt makes a **conditional, atomic reservation** in Redis (one Lua
script) **before** the password is checked: if every counter is below its limit,
all three are incremented; if any is already at its limit, **nothing** is
incremented and the request gets `429` with `Retry-After` (seconds left in that
counter's window). Rejected attempts therefore consume no budget, and parallel
bursts can't race past the limits. Counters are fixed windows of
`LOGIN_WINDOW_SECONDS`.

| Variable | Counts attempts per… | Default |
|---|---|---|
| `LOGIN_MAX_PER_EMAIL_IP` | (email, client IP) — the hard lock. Keyed on the IP so one attacker IP can't lock the victim out; only the global cap below can, and that needs guesses from many IPs (≥ 6 with the defaults) | `5` |
| `LOGIN_MAX_PER_EMAIL` | email, any IP — looser cap on distributed guessing. Only allowed attempts count, so a single IP can add at most `LOGIN_MAX_PER_EMAIL_IP` per window; reaching the cap takes many IPs | `30` |
| `LOGIN_MAX_PER_IP` | client IP, any email — failures only (a successful login refunds its slot) | `20` |
| `LOGIN_WINDOW_SECONDS` | window length | `900` |

All four must be **≥ 1**; a `0` (or negative) value refuses to boot with a
validation error naming the setting.

A username that isn't syntactically an email address is refused with the generic
`401 Incorrect email or password` **before** any counter is touched. Login counters
live under `login:attempts:`; the MFA code limit (`mfa:attempts:`) and the
current-password checks for password change / turning two-factor off or on
(`pwd:attempts:`) use their own namespaces, so no login username can reach them.

**Redis requirements.** The throttle runs Lua scripts that use `EXPIRE … NX`,
so it needs **Redis ≥ 7.0** (compose ships `redis:7`). It assumes a **single
Redis node**: the three counter keys aren't hash-tagged, so Redis Cluster is not
supported. A blocking counter that somehow lost its TTL is given one on the next
attempt, so it can't stay locked forever.

A successful login clears that email's two counters and atomically refunds its
per-IP slot (never below 0), so NATed users aren't throttled by their own successful logins.
If Redis is unreachable the check fails **open** (a warning is logged). Unknown emails cost the same
Argon2 work as wrong passwords.

**Client IP.** The backend believes `X-Real-IP` (else the right-most untrusted
`X-Forwarded-For` hop) only when the TCP peer is in `TRUSTED_PROXY_CIDRS`
(comma-separated; default loopback + private ranges, i.e. the bundled nginx on a
Docker or Kubernetes network). Any other peer is keyed on its socket address.
nginx overwrites both headers with `$remote_addr`. If nginx itself sits behind a
load balancer or ingress controller, `$remote_addr` is that proxy and all users
share one IP bucket: set the frontend's `REAL_IP_FROM` to the proxy's CIDR(s)
(Helm: `frontend.realIpFrom`) and nginx recovers the client from `X-Forwarded-For`
(`set_real_ip_from` + `real_ip_recursive`).

> **Docker Desktop (macOS/Windows):** published ports are NATed, so nginx sees
> every client as the Docker gateway (e.g. `172.18.0.1`) and all local clients
> share one per-IP bucket. On a Linux host the real client IP is preserved.

> The Postgres credentials (`user`/`password`) and `REDIS_PASSWORD=devredispass`
> are **local-development defaults**; production (`ENVIRONMENT=production`)
> refuses them. Change them — and `SECRET_KEY` — before deploying.
