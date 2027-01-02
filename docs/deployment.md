# Deployment

Publishing a GitHub release (tag `vX.Y` or `vX.Y.Z`) builds two multi-arch
(`linux/amd64`, `linux/arm64`) images and pushes them to Docker Hub
(`.github/workflows/images.yml`). Nothing else publishes: pushes to `main` and pull
requests (including from forks) never do.

| Image | Runs | Port |
|---|---|---|
| `sochub/sochub-backend` | API (default command), Celery worker, migrations, admin scripts | 8000 |
| `sochub/sochub-frontend` | nginx: the web UI, proxies `/api/v1` to `BACKEND_UPSTREAM` | 8080 |

Tags: `7.4` from release `v7.4`; `7.4.1` and `7.4` from release `v7.4.1`; plus `sha-<short>`, and `latest`
for the newest non-pre-release. A release whose tag is neither form fails instead of publishing only
`sha-<short>`. Pin a version in production, not `latest`; the Helm chart defaults to its `appVersion`.

Both images run as non-root users (backend uid 10001, frontend uid 101) and
carry no secrets; all configuration comes from environment variables.

## What every deployment needs

| Piece | Notes |
|---|---|
| PostgreSQL 15+ | Container, RDS, Cloud SQL, ... → `DATABASE_URL=postgresql+asyncpg://...` |
| Redis 7 | With a password → `REDIS_URL=redis://:<password>@host:6379/0` |
| Backend env | `SECRET_KEY`, `ENCRYPTION_KEY` (≥32 chars, different from `SECRET_KEY`), `DATABASE_URL`, `REDIS_URL`, `ENVIRONMENT=production`, `PUBLIC_BASE_URL` and `FRONTEND_URL` (public `https://` URLs), `BACKEND_CORS_ORIGINS`, optional `AI_*` / `STORAGE_*` / `DB_POOL_*` ([configuration.md](configuration.md)). Production refuses to start without these |
| Frontend env | `BACKEND_UPSTREAM` (default `http://backend:8000`), `MAX_UPLOAD_MB`, `HSTS_HEADER` (value only, e.g. `max-age=31536000; includeSubDomains`), `REAL_IP_FROM` (CIDRs of the proxy in front of nginx) |
| Attachments | A persistent volume at `/data/attachments`, or `STORAGE_BACKEND=s3` (required where disks are ephemeral, e.g. Fargate) |
| TLS | Terminate at a proxy or load balancer in front of the frontend's port 8080 |

The backend image runs three ways; only the command changes:

| Role | Command | Replicas |
|---|---|---|
| API | _(image default)_ `uvicorn app.main:app --host 0.0.0.0 --port 8000` | 1+ |
| Worker | `celery -A app.worker.celery_app worker -Q celery,automation --loglevel=info` | 1+ |
| Scheduler (beat) | `celery -A app.worker.celery_app beat --loglevel=info -s /tmp/celerybeat-schedule` | **exactly 1** |
| Migrations | `alembic upgrade head` | one-off, before API/worker start on each upgrade |
| Slack Socket Mode | `python -m app.slack_socket` | 1 (a 2nd for redundancy is fine); idles if no tenant uses Socket Mode |

Create the first admin once the stack is up:
`python -m app.scripts.create_super_admin --email you@example.com` (same image, interactive).

Health checks: backend `GET /health` on 8000, frontend `GET /` on 8080.

Metrics: backend `GET /metrics` on 8000, off by default ([Monitoring with Prometheus](#monitoring-with-prometheus)).

Both images run with a read-only root filesystem if `/tmp` is writable (backend: also `/home/app`;
frontend: also `/etc/nginx/conf.d`, where the config templates are rendered at start).

Release images are signed keylessly with cosign (GitHub OIDC). Verify before deploying:

```bash
cosign verify docker.io/sochub/sochub-backend:7.4 \
  --certificate-identity-regexp '^https://github.com/sochub/soc-hub/.github/workflows/images.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## VPS / single server (Docker Compose)

```bash
curl -O https://raw.githubusercontent.com/sochub/soc-hub/main/docker-compose.prod.yml
curl -o .env https://raw.githubusercontent.com/sochub/soc-hub/main/.env.prod.example
# edit .env: replace every CHANGE_ME (SOCHUB_TAG too: a release such as 7.4)
docker compose -f docker-compose.prod.yml up -d
docker compose -f docker-compose.prod.yml run --rm backend python -m app.scripts.create_super_admin --email you@example.com
```

`migrate` runs on every `up` and exits; backend and worker wait for it.
Redis keeps queued background tasks in the `redis_data` volume (append-only file), so they survive restarts.
Backend temp files (spooled uploads) live on the `backend_tmp` volume: keep free disk for
(concurrent uploads) x `MAX_UPLOAD_MB` ([configuration.md](configuration.md#evidence-attachments)).
Upgrade by changing `SOCHUB_TAG` and running `up -d` again. Put Caddy or
another TLS proxy in front of `HTTP_PORT`.

## AWS ECS Fargate

- **One task definition** with `frontend` and `backend` containers: containers
  in a task share `localhost`, so set `BACKEND_UPSTREAM=http://localhost:8000`.
  Expose 8080 through an Application Load Balancer (HTTPS listener).
- **Worker**: a second service from the backend image with the worker command,
  desired count 1 or more.
- **Beat (scheduler)**: a third service from the backend image with the beat command,
  desired count **exactly 1** (set maximum percent to 100 so a deployment never runs two:
  scheduled jobs would run twice). Without it, periodic jobs (SLA checks, scheduled workflows,
  email intake, digests) never run.
- **Slack Socket Mode**: one more service with `python -m app.slack_socket`
  (outbound only, so no load balancer target).
- **Migrations**: a one-off task (`aws ecs run-task` with command
  `alembic upgrade head`) before rolling a new tag.
- **State**: RDS PostgreSQL and ElastiCache Redis (or Redis as its own small
  service). Fargate disks are ephemeral: use `STORAGE_BACKEND=s3`.
- **Secrets**: pass `SECRET_KEY`, `ENCRYPTION_KEY`, DB and Redis passwords (or the whole
  `DATABASE_URL` / `REDIS_URL`) from Secrets Manager or SSM Parameter Store via the task
  definition's `secrets`, to the API, worker, beat, Slack and migration tasks alike. Set
  `PUBLIC_BASE_URL` and `FRONTEND_URL` to the ALB's public `https://` URL in every one of them
  (the migration task too: it loads the same settings and refuses to start otherwise).
- **AI**: `AI_PROVIDER=bedrock` uses the task role, with no keys in config
  ([configuration.md](configuration.md#ai-provider)).

## Kubernetes

- `Deployment` + `Service` named `backend` (port 8000) and `frontend`
  (port 8080); the frontend's default `BACKEND_UPSTREAM` already matches.
  Expose `frontend` through an Ingress with TLS.
- Worker: a `Deployment` with the worker command; beat: a `Deployment` with `replicas: 1`; Slack Socket Mode: a
  `Deployment` with `python -m app.slack_socket` (no Service needed, it only connects out).
- Migrations: a `Job` (or a Helm pre-upgrade hook) running `alembic upgrade head`, with the same env as the
  API (`ENVIRONMENT`, `PUBLIC_BASE_URL`, `FRONTEND_URL`, secrets).
- Ingress: raise the controller's body size to at least `MAX_UPLOAD_MB` and its timeouts (MCP streams stay open
  up to an hour, AI calls about two minutes); ingress-nginx: `proxy-body-size`, `proxy-read-timeout: "3600"`,
  `proxy-send-timeout: "300"`.
- Attachments: a `PersistentVolumeClaim` at `/data/attachments`, or S3.
- Secrets: a `Secret` mounted with `envFrom`; images run fine with
  `runAsNonRoot: true`, `allowPrivilegeEscalation: false` and `readOnlyRootFilesystem: true` (see above).
  The Helm chart in `deploy/helm/sochub` does all of this, plus NetworkPolicies.

## Monitoring with Prometheus

`/health` only says that the API process answers. `GET /metrics` shows whether background work keeps up. It is off
(404) until `METRICS_TOKEN` is set for the API; Prometheus sends the same value as a bearer token. Generate one with
`python3 -c "import secrets; print(secrets.token_urlsafe(48))"`.

| Metric | Meaning |
|---|---|
| `sochub_queue_length{queue}` | Tasks waiting for a worker in `celery` (SLA checks, notifications, enrichment, AI triage) and `automation` (workflow runs, email intake) |
| `sochub_tasks_unacked` | Tasks workers have fetched and not acknowledged yet, both queues together |
| `sochub_workflow_runs{status}` | Active workflow runs: `queued`, `running`, `waiting` |
| `sochub_alerts_pending{severity}` | Alerts waiting for triage: `critical`, `high`, `medium`, `low`, `info`, `other` |
| `sochub_oldest_pending_alert_age_seconds` | Age of the oldest alert waiting for triage, `0` if there is none |
| `sochub_cases_sla_breached{type}` | Open cases that missed their `response` / `resolution` SLA target |
| `sochub_integration_errors{kind}` | Enabled integrations whose last run failed: `mailbox` (email intake), `ticketing` |
| `sochub_metrics_source_up{source}` | `1` if `redis` / `postgres` answered this scrape, `0` if not |

How to read them:

- **`sochub_queue_length` counts waiting tasks only**, not those a worker has already fetched. A short queue therefore
  doesn't mean idle workers, but a queue that keeps growing means they can't keep up: add worker replicas.
- **An empty queue doesn't prove that scheduled work runs.** The `beat` process starts SLA checks, mailbox polling and
  scheduled workflows. If it stops, they are no longer queued and no metric here shows it: monitor that `beat` is up.
- **`sochub_tasks_unacked` is not "running right now".** It covers prefetched tasks (by default up to 4 per pool
  process), delayed ones (retries) and running ones that are acknowledged at the end, such as workflow steps. Other
  tasks leave it as soon as they start. After a worker crash its tasks stay in it until they are redelivered.
- **`sochub_cases_sla_breached` follows the SLA sweep**, which runs every 5 minutes in a worker. A case stays counted
  until it is resolved or closed, even if it was acknowledged late in the meantime. The app compares each case with its
  current target instead, so the numbers can differ after a severity or SLA target was changed.
- **`queued` runs are loop iterations** (`for_each`) that haven't started. Any other run is `running` from the moment it
  is created, even while its first task still waits in the `automation` queue. `waiting` runs wait for an answer
  or for their loop, which can take days and is not a backlog.
- **If Redis or PostgreSQL doesn't answer within 3 seconds**, its metrics are missing (not `0`) and
  `sochub_metrics_source_up` is `0`. The scrape itself still succeeds, so alert on that metric as well as on `up`
  (keep `scrape_timeout`, 10 s by default, above those 3 seconds).
- Values are totals over the whole installation; database values leave out deactivated organizations. No
  organization names, alert titles, addresses or other case data are exposed.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: sochub
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/sochub-metrics-token   # contains the METRICS_TOKEN value
    static_configs:
      - targets: ["backend:8000"]
```

Every API replica returns the same installation-wide values. Scrape one of them (the service name is enough), or
aggregate with `max`, not `sum`.

**Reaching the endpoint.** Scrape the backend directly. The frontend nginx does not proxy `/metrics`, so it is not
reachable from outside; keep it that way, because the token travels in clear text on this connection.

- **Docker Compose** (`docker-compose.prod.yml`): set `METRICS_TOKEN` in `.env`. The backend publishes no
  port, so run Prometheus in the same Docker network (`<project>_default`).
- **Kubernetes / Helm**: pass `METRICS_TOKEN` through `extraEnv` (from a Secret you created beforehand). The chart's
  NetworkPolicy lets only the frontend connect to the API, so add your own that allows Prometheus to reach
  the API pods (`app.kubernetes.io/component: api`) on port 8000.

Requests to `/metrics` are not written to the audit log, not even with a wrong token.

## Publishing a release (maintainers)

1. Create a Docker Hub access token with read/write on the `sochub` namespace.
2. In GitHub → Settings → Environments, create **`dockerhub`** and add the secrets
   `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` there (not as repository secrets).
   Recommended protection: deployment branches and tags limited to `v*`, and yourself
   as required reviewer.
3. Publish a release: `gh release create v7.5 --generate-notes` (or from the GitHub
   UI). Only people with write access can create releases, so contributors' pull
   requests can't trigger a publish.
