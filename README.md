# Aegis

### An evidence-first AI SRE copilot for the services you already monitor with Prometheus and Loki

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-control--plane-009688?logo=fastapi&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker_Compose-ready-2496ED?logo=docker&logoColor=white)
[![Tests](https://github.com/underratedgitter/Aegis/actions/workflows/tests.yml/badge.svg)](https://github.com/underratedgitter/Aegis/actions/workflows/tests.yml)
[![Kubernetes smoke](https://github.com/underratedgitter/Aegis/actions/workflows/k8s-smoke.yml/badge.svg)](https://github.com/underratedgitter/Aegis/actions/workflows/k8s-smoke.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)

Aegis watches a small checkout-and-inventory application, detects abnormal behavior, correlates related signals into incidents, investigates them using real telemetry and runbooks, and proposes a bounded remediation.

> Aegis is a local observability and incident-response demo. It does not replace production alerting, authentication, on-call infrastructure, or change-management controls.

It is deliberately runnable without an API key. Local fallback mode performs the complete telemetry and approval workflow deterministically; setting `OPENAI_API_KEY` enables the optional tool-calling investigator.

| Start here | Link |
|---|---|
| Control room | <http://localhost:8000> |
| API documentation | <http://localhost:8000/docs> |
| Grafana signals | <http://localhost:3001> or <http://localhost:3002> |
| Quick demo | [Run Aegis](#run-aegis) |
| Safety model | [Human-approved remediation](#safety-model-and-design-decisions) |

## Contents

- [What Aegis demonstrates](#what-aegis-demonstrates)
- [Run Aegis](#run-aegis)
- [Watch your own services](#watch-your-own-services)
- [Demo workflow](#demo-workflow-at-a-glance)
- [Architecture](#architecture)
- [Useful API calls](#useful-api-calls)
- [Releases](#releases)
- [Kubernetes deployment](#kubernetes-deployment)
- [Local development](#local-development)
- [Safety and design decisions](#safety-model-and-design-decisions)
- [Remediation safety](#remediation-safety)
- [Webhook notifications](#webhook-notifications)
- [Webhook receiver demo](#webhook-receiver-demo)
- [Troubleshooting](#troubleshooting)
- [License](#license)

## What Aegis demonstrates

- `checkout` calls `inventory`, exposes Prometheus metrics, and emits JSONL logs.
- Bounded chaos for latency, 5xx errors, dependency failure, and CPU stress.
- Prometheus, Grafana, Loki, and Promtail in Docker Compose.
- Threshold alerts plus a rolling z-score detector.
- A configurable checkout availability SLO (default 99.5% over 30 minutes) with a fast burn-rate alert (default 6x over 2 minutes, with a 0.5 req/s floor), so a fast error-budget burn opens an incident before the 15% error-rate threshold.
- Optional HMAC-signed webhook notifications plus Slack and PagerDuty adapters for incident opened, resolved, and escalated events.
- Root-cause correlation: checkout error/latency signals merge into an inventory incident when the inventory dependency is the common signal.
- An evidence-citing investigator with five read-only tools: current metrics, recent logs, runbooks, incident timeline, and past-incident memory.
- Incident memory: an investigation reads finished incidents with the same root cause and cites what fixed them.
- A Markdown postmortem for every resolved incident, with its timeline, evidence, remediation, verification, and next checks.
- A safe remediation allowlist: clear an injected fault or change a demo replica-count gauge from 1–3. No shell, Docker socket, arbitrary URL, or arbitrary command execution.
- A small web control room showing incident state, evidence, timeline, metrics, and the approval gate.
- SQLite incident history and MTTR calculation.

## Run Aegis

Requirements: Docker Desktop or another Docker Engine with Compose, plus `python3` and `curl` on the host (`make start` uses them to generate a key and wait for the control room).

If your Docker context is Colima on macOS, `make start` automatically starts Colima when it is
stopped. You can disable that behavior with `AUTO_START_DOCKER=0 make start`.

```bash
cp .env.example .env
make start
```

`make start` builds and starts every container in the background, waits for the control room,
and opens the local pages automatically. Published ports bind to `127.0.0.1` by default; set
`AEGIS_BIND_ADDR` to change that.

- Aegis control room: <http://localhost:8000>
- Grafana: <http://localhost:3001> (or `3002` if 3001 is occupied; default credentials: `admin` / `admin`)
- Prometheus: <http://localhost:9091>
- Checkout: <http://localhost:8080> (or the next free port if 8080 is occupied)
- Inventory: <http://localhost:8081>

On macOS, you can also double-click [`start.command`](start.command) to run the same startup
flow. To start the stack without opening browser tabs, use `OPEN_BROWSER=0 make start`.

If host port 3001 is already in use, `make start` automatically selects the next available
Grafana port. You can also choose one explicitly without changing the other services:

```bash
GRAFANA_PORT=3002 make start
```

The checkout port (8080) is handled the same way: `make start` picks the next free port, or set
`CHECKOUT_PORT=8082 make start`.

A port that `make start` picks itself is saved to `.env` (as `CHECKOUT_PORT` / `GRAFANA_PORT`, next to
`AEGIS_API_KEY`), because `docker compose` reads that file too. A later plain `docker compose up`
therefore publishes the same ports instead of falling back to 8080 and failing while it is busy. Re-runs
are stable: the saved port is reused while it is free (or already published by this stack), otherwise
the next free port is chosen and the saved value is updated. Ports you pass explicitly are never
written. Ports used by the other services (8000, 8081, 9091, 3100) are never auto-picked.

Fault injection, approval, and execution are protected by a shared `AEGIS_API_KEY`. If none is set,
`make start` generates one and appends it to `.env`. Paste it into the control room's **API key**
box before using the action buttons; the key is kept in the browser's session storage. Without a
key, `/api/chaos` and the service admin routes return 503.

The control room is the recommended demo surface. If you want traffic before injecting a fault:

```bash
python3 scripts/smoke.py --count 100
```

`scripts/smoke.py` defaults to `--checkout-url http://localhost:$CHECKOUT_PORT` (8080 when unset) and `--count 20`.

Or inject a failure from a terminal, passing the key from `.env`:

```bash
export AEGIS_API_KEY="$(grep '^AEGIS_API_KEY=' .env | tail -1 | cut -d= -f2-)"
python3 scripts/chaos.py --service inventory --fault dependency --duration 60
```

`chaos.py` reads `AEGIS_API_KEY` from the environment (or `--api-key`). Faults are `latency`, `errors`, `dependency`, and `cpu`; `--duration` is 1–900 seconds and `--intensity` is 0.1–10. Pass `--random` to keep injecting random bounded incidents. `make chaos` runs the single-fault example above (using the exported `AEGIS_API_KEY`).

Wait for the incident engine to detect the failure. The expected flow is:

1. `inventory_dependency_errors`, checkout 5xx rate, and possibly checkout p95 latency rise.
2. The engine correlates those signals under `dependency:inventory`.
3. Aegis collects Prometheus values, recent JSON logs, the inventory runbook, and its own timeline.
4. The incident moves to `recommendation_pending` with a proposed `clear_fault` action.
5. Click **Approve recommendation**, then **Execute approved fix** (with the API key entered).
6. The fault clears; after two healthy polling cycles the incident is marked resolved and contributes to MTTR.

To use a real LLM investigator, add a key to `.env` before starting Compose:

```dotenv
OPENAI_API_KEY=...
OPENAI_MODEL=gpt-4.1-mini
```

The key is only used by the control-plane investigator. The agent still has the same narrow read tools and the same remediation approval gate.

## Watch your own services

By default Aegis watches its bundled checkout/inventory demo. To point it at your own services, describe them in a TOML **service catalog** and set `AEGIS_CATALOG_PATH`. [`examples/payments-catalog.toml`](examples/payments-catalog.toml) is a complete, commented example.

```bash
AEGIS_CATALOG_PATH=examples/payments-catalog.toml \
PROMETHEUS_URL=http://prometheus.internal:9090 \
AEGIS_RUNBOOK_DIR=./my-runbooks \
.venv/bin/python -m aegis.control_main
```

A catalog has three tables:

| Table | Purpose |
|---|---|
| `[[services]]` | A service Aegis watches. `logs` is a LogQL stream selector such as `{job="payments"}`: investigations and the Telemetry view read that service's recent lines (last hour) from Loki at `LOKI_URL`; JSON lines keep their fields, other lines become the message. Without `logs`, Aegis reads `<name>.jsonl` from `AEGIS_LOG_DIR`, as the demo does. `liveness` (required for a service that owns signals) names the signal saying it answers scrapes; while that signal says it is up, an empty query result means "no traffic" and is healthy, otherwise it is missing data and counts towards the telemetry-blind incident. `admin_url` and `faults` are optional: set them only for a service that implements the Aegis admin API (`GET /healthz`, `POST /admin/faults/clear`, `POST /admin/scale`). |
| `[[signals]]` | A PromQL query with a `threshold`, `severity` and `direction` (`gt` or `lt`). When it breaches for `AEGIS_DETECTION_CYCLES` cycles it opens an incident under its `cause`. Optional `runbook` and `fault` refine the investigation when this signal fired. |
| `[[causes]]` | A root-cause key that incidents correlate on, with the `hypothesis`, `confidence` and `runbook` the investigator starts from. `absorbs` and `via` file a service's symptoms under a dependency while the dependency's signal breaches, so one fault opens one incident. `target` and `fault` name the automated fix; without them the cause is advisory. |

Optional `[metrics]` (named queries for the metric panel and the investigator; defaults to every non-liveness signal) and `[slo]` (`name`, `requests_query`, `errors_query`) complete it.

The catalog is validated at startup: an unknown service, cause or signal, a duplicate name, a fault the target does not list, or a non-HTTP `admin_url` stops Aegis with a message naming the problem. With a catalog, `AEGIS_REMEDIATION_ALLOWED_ACTIONS` left at its default allows every catalog service that has an `admin_url`; an explicit value may only name those services.

An investigation reads the newest lines of the incident's own services (those whose signals fired, plus the fix target), so a busy neighbour cannot crowd them out.

For a Prometheus or Loki that needs credentials, set `PROMETHEUS_BEARER_TOKEN`, or `PROMETHEUS_USERNAME` and `PROMETHEUS_PASSWORD`, and likewise `LOKI_BEARER_TOKEN` or `LOKI_USERNAME` and `LOKI_PASSWORD`. A multi-tenant Loki also needs `LOKI_TENANT_ID`, which is sent as `X-Scope-OrgID` (join tenants with `|` to query several). Each backend receives only its own credentials. Use `https://` URLs when you send credentials. In Kubernetes, add them to the `aegis-secrets` Secret, which the control plane loads with `envFrom`.

In Docker Compose or Kubernetes, mount the catalog file and your runbooks into the control-plane container (for example at `/config/catalog.toml` and `/config/runbooks`) and set `AEGIS_CATALOG_PATH` and `AEGIS_RUNBOOK_DIR` to those paths. Compose passes `AEGIS_CATALOG_PATH` through from your environment.

Services without an `admin_url` get detection, correlation, investigation, runbooks, notifications and postmortems, and no automated fix: their incidents stay `open` for an operator. When a service does have an `admin_url`, Aegis sends it `AEGIS_API_KEY` as a bearer token, just as it does to the demo services. Only configure admin URLs you control.

## Architecture

```text
                 ┌──────────────────────┐
 chaos.py/UI ───▶│ checkout ──────────── │──▶ inventory
                 │ metrics + JSON logs   │    metrics + JSON logs
                 └──────────┬───────────┘    └──────────┬──────────
                            │ Prometheus                 │
                            ▼                            ▼
                    ┌───────────────┐            ┌───────────────┐
                    │ Prometheus    │            │ Loki/Promtail │
                    └───────┬───────┘            └───────┬───────┘
                            └──────────────┬─────────────┘
                                           ▼
                         ┌────────────────────────────────┐
                         │ Aegis control plane             │
                         │ rules → correlation → agent     │
                         │ → approval → bounded executor   │
                         └────────────────┬───────────────┘
                                          ▼
                                  SQLite + web UI
```

The Compose topology is the reliable local demo. The service container boundaries and HTTP admin surface make it straightforward to move the demo services to Kubernetes later; the important safety boundary is that the executor talks only to explicit service endpoints and does not receive a cluster-admin credential.

## Demo workflow at a glance

```text
traffic → metrics/logs → detection → correlation → investigation
       → recommendation_pending → human approval → safe remediation → resolution
```

The dashboard is the best place to watch the workflow, while Grafana provides the underlying Prometheus and Loki data.

## Useful API calls

Every `/api` endpoint, reads included, requires `Authorization: Bearer $AEGIS_API_KEY` whenever a key is configured, because incidents, logs and metrics are customer data. The UI shell, `/healthz`, `/readyz`, `/metrics` and the API docs stay open; the control room asks for the key once and keeps it for the browser tab; the examples below assume the key is exported as in [Run Aegis](#run-aegis). Interactive API docs are served at <http://localhost:8000/docs> (with ReDoc at <http://localhost:8000/redoc>).

### Control plane

```bash
# Liveness and readiness
curl http://localhost:8000/healthz
curl http://localhost:8000/readyz
# Current state
curl http://localhost:8000/api/overview

# Force one engine evaluation
curl -X POST http://localhost:8000/api/engine/run-once \
  -H "Authorization: Bearer $AEGIS_API_KEY"

# Inspect incidents (filters: status, severity, search, page, limit). The list is filtered,
# counted and paged in SQL over the whole history and returns summaries: the evidence
# history is only in the single-incident response.
curl http://localhost:8000/api/incidents
curl http://localhost:8000/api/incidents/<incident-id>   # latest 100 events; ?events_limit=&events_before= to page
# A resolved or closed incident can be downloaded as a Markdown postmortem (409 while active)
curl -o postmortem.md http://localhost:8000/api/incidents/<incident-id>/postmortem
# The export streams every incident (full records for json, summary columns for csv), oldest first
curl 'http://localhost:8000/api/incidents/export?format=csv'

# Trigger investigation manually
curl -X POST http://localhost:8000/api/incidents/<incident-id>/investigate \
  -H "Authorization: Bearer $AEGIS_API_KEY"

# The UI normally performs these two calls after investigation
curl -X POST http://localhost:8000/api/incidents/<incident-id>/approve \
  -H "Authorization: Bearer $AEGIS_API_KEY" \
  -H 'content-type: application/json' -d '{"approver":"demo-operator"}'
curl -X POST http://localhost:8000/api/incidents/<incident-id>/execute \
  -H "Authorization: Bearer $AEGIS_API_KEY" \
  -H 'content-type: application/json' -d '{"approver":"demo-operator"}'
```

`execute` returns `status` `executed`, `already_executed` (this approval already ran; nothing was called) or `dry_run`, plus the `idempotency_key`, `attempts` and initial `verification` state. It answers HTTP 409 when refused (not approved, already executing, not permitted, target busy), 429 with `Retry-After` over the per-target limit, and 502 when the service did not accept the action.

`GET /readyz` returns HTTP 503 (`status: unavailable`) when the SQLite database cannot be queried, the incident-engine thread has stopped, or the engine is stalled (no successful cycle within the heartbeat limit; see [Engine supervision](#engine-supervision)). `checks.engine` says which (`ok`, `degraded`, `stalled`, `stopped`) and `checks.engine_reason` explains a non-ok state. Prometheus and Loki being down, or the engine failing cycles while its heartbeat is still fresh, only report `status: degraded` with HTTP 200, because Aegis can still serve and record incidents without them. Compose uses `/readyz` for the control plane and `/healthz` for the demo services.

Other control-plane routes:
- `POST /api/incidents/{id}/resolve` (requires key): Close an incident by hand with `{"approver": "...", "note": "why"}` (note required, 3 to 500 characters). Allowed from `open`, `investigating`, `recommendation_pending` and `approved`; refused with 409 for `executing` (a remediation owns the incident until it finishes) and for incidents already resolved or closed. It records a `resolved` event, an `incident_resolve` audit entry and `data.resolution`. The Resolve button in the incident detail does the same after a confirmation that asks for the note. If the signal is still firing the incident reopens within `AEGIS_REOPEN_COOLDOWN_SECONDS`.
- `POST /api/incidents/batch/approve` (requires key): Batch-approve all incidents in `recommendation_pending`.
- `POST /api/chaos` (requires key): Inject bounded faults into demo services (`service`, `fault`, `duration_seconds`, `intensity`).
- `GET /api/audit` (requires key): Audit trail entries, newest first, paged and filtered in SQL (`?limit=50&offset=0&action=&incident_id=&approver=`; `total` counts every match).
- `GET /api/engine/status`: Engine heartbeat (last success, last error, consecutive failures, cycle counts) and the state of the Prometheus, Loki and LLM circuit breakers.
- `GET /api/notifications/status`: Per-destination delivery counts, paused/active state, last success/failure times, the next scheduled quiet-window change (`pause_next_change`, with the earliest in `next_pause_change`), queue depth and worker state. It never returns endpoint URLs or credentials.
- `GET /api/notifications/history`: The newest delivery outcomes (`?limit=20`, max 100; optional `destination=webhook|slack|pagerduty`, `result=delivered|failed|dropped`, and `since`/`until` dates in `YYYY-MM-DD` form) for the Settings log. Payloads and endpoint details are not stored.
- `GET /api/notifications/history/export`: Download the filtered delivery log as CSV using the same `limit`, `destination`, `result`, `since`, and `until` parameters.
- `POST /api/notifications/history/clear` (requires key): Clear the Settings delivery log. The audit trail is not affected.
- `POST /api/notifications/resume-all` (requires key): Resume every configured destination and persist the change.
- `POST /api/notifications/test` (requires key): Queue a synthetic test delivery to configured, unpaused destinations (`{"destination": "all"|"webhook"|"slack"|"pagerduty"}`). The generic webhook receives `notification.test`; PagerDuty receives a resolve for an unused test dedup key, never a trigger.
- `POST /api/notifications/{destination}/pause` and `/resume` (require key): Stop or restart new deliveries to one destination at runtime. Already-queued events still drain, and the pause is persisted in SQLite so it survives a restart.
- `POST /api/notifications/{destination}/windows` (requires key): Save `{"windows": "22:00-07:00,12:00-12:30"}` or reset with `{"reset": true}` the daily quiet windows for one destination. An empty list means no scheduled pause; saved hours apply immediately, persist in SQLite, and override `AEGIS_*_PAUSE_WINDOWS` until reset.
- `GET /metrics`: The control plane's own Prometheus metrics (not part of the OpenAPI schema; Compose Prometheus scrapes it as job `control`): `aegis_engine_cycle_seconds` (histogram), `aegis_engine_cycle_failures_total{reason}`, `aegis_engine_up`, `aegis_engine_consecutive_failures`, `aegis_engine_last_success_age_seconds`, `aegis_incidents_open`, `aegis_remediation_executions_total{result}`, `aegis_notification_deliveries_total{destination,result}`, `aegis_backend_errors_total{backend}` and `aegis_breaker_open{backend}`.
- `GET /api/metrics`: Current Prometheus metric snapshot for checkout/inventory.
- `GET /api/logs`: Recent structured JSON logs (`?service=checkout|inventory&limit=40`).
- `GET /api/runbooks`: Available incident runbooks from `runbooks/`.

The control plane rate-limits each client with two separate budgets per window (`AEGIS_RATE_LIMIT_WINDOW`, default 60 seconds): reads (`GET`) allow `AEGIS_RATE_LIMIT_MAX` requests (default 100) and mutations (`POST`) allow `AEGIS_RATE_LIMIT_MUTATION_MAX` (default 30), so a few tabs polling the API cannot block Approve or Execute. `/`, `/static/*`, `/healthz`, `/readyz` and `/metrics` are not counted. The window uses the monotonic clock.

#### HTTP hardening

- **Failed-key lockout:** a client that presents a wrong bearer token `AEGIS_AUTH_FAIL_MAX` times (default 10) within `AEGIS_AUTH_FAIL_WINDOW` seconds (default 60) receives `429` with a `Retry-After` header on protected routes, even if it then sends the right key. Requests with no token are not counted. The counters are in memory and per process, keyed by the TCP peer address; behind a reverse proxy every client shares the proxy's address, so apply per-client limits at the proxy as well. The demo services' admin routes use the same lockout.
- **Request size:** bodies larger than `AEGIS_MAX_BODY_BYTES` (default 65536) are refused with `413`, whether declared by `Content-Length` or streamed. `approver` must be 2-80 plain characters (letters, digits, space, `. _ @ + -`), and request bodies reject unknown fields.
- **Security headers:** every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive `Permissions-Policy`, and a `Content-Security-Policy` (`default-src 'self'`, no external origins, inline handlers only via `script-src-attr`; `/docs` and `/redoc` get a relaxed policy so Swagger UI can load from jsDelivr; the demo services send `default-src 'none'`). `Strict-Transport-Security` is added when the request arrived over HTTPS, so terminate TLS in front of Aegis for anything beyond localhost.
- **Host header:** requests whose `Host` is not allowed get `400`, which stops a DNS-rebinding page from reading the API under its own hostname. Allowed by default: `localhost`, `127.0.0.1` and the Compose service names `control`, `checkout` and `inventory` (any port). Set `AEGIS_ALLOWED_HOSTS` to a comma-separated list of extra bare hostnames (`ops.example.com`, or `*.example.com`) when you reach Aegis by another name or bind it with `AEGIS_BIND_ADDR` to a LAN address; a bare `*`, a scheme, a port or a path is rejected at startup. IPv6 literals are not supported. Compose passes the variable to all three Aegis containers.
- **CORS:** disabled by default, so browsers only allow same-origin use (the bundled control room needs nothing). To let another web origin call the API, set `AEGIS_CORS_ORIGINS` to a comma-separated list of origins such as `https://ops.example.com,http://localhost:3000`. Wildcards and paths are rejected, credentials are never allowed, and only `GET`/`POST` with the `Authorization`, `Content-Type` and `X-Request-Id` headers are permitted.
- **Startup checks:** invalid configuration (a non-integer or out-of-range number, a malformed URL or port, a bad CORS origin) stops the process at startup with a message listing every problem, instead of silently falling back to a default. When `AEGIS_API_KEY` is unset the demo still runs, but a `SECURITY WARNING` is logged on every start: every `/api` route, reads and writes, is then open to anyone who can reach the port. Always set a key for a shared or production deployment.

### Demo services (Checkout & Inventory)

Each demo service also exposes its own application and admin endpoints:

- `GET /healthz` — Service liveness check (no dependencies, always cheap).
- `GET /readyz` — Readiness: `checks.dependency` reports whether the `DEPENDENCY_URL` service answers (`ok`/`unavailable`). A down dependency yields `status: degraded` but still HTTP 200.
- `GET /metrics` — Prometheus metrics scrape target.
- `GET /api/checkout` (Checkout: port 8080) — Process an order and call the inventory dependency.
- `GET /api/inventory` (Inventory: port 8081) — Check inventory availability for the demo SKU.
- `GET /admin/faults` (requires key) — View currently active faults on the service.
- `POST /admin/faults` (requires key) — Direct fault injection (`fault`, `duration_seconds`, `intensity`).
- `POST /admin/faults/clear` (requires key) — Clear active faults (`{"fault": "<fault_name>"}` or empty for all).
- `POST /admin/scale` (requires key) — Set simulated replica gauge (`{"replicas": 1..3}`).

## Releases

Aegis follows [Semantic Versioning](https://semver.org/). Release notes live in
[`CHANGELOG.md`](CHANGELOG.md), and a release is cut by pushing a `v<version>` tag (for example
`v1.0.0`). The release workflow re-runs lint, type-check and the test suite, builds and checks the
wheel and sdist, publishes the container image, and creates the GitHub release from the matching
changelog section. The tag must equal the `version` in `pyproject.toml`.

Install the package without Docker when you already have the telemetry stack and runbooks:

```bash
pip install .                 # or: pip install dist/aegis-2.0.0-py3-none-any.whl
aegis-control                 # control plane; reads AEGIS_* settings and PORT
PORT=8081 SERVICE_NAME=inventory aegis-service
PORT=8080 DEPENDENCY_URL=http://localhost:8081 aegis-service
aegis-backup                  # same as python -m aegis.backup_main
```

The console scripts are thin wrappers over the same modules, so `python -m aegis.control_main`,
`python -m aegis.service_main` and `python -m aegis.backup_main` keep working. The runbooks are
read from `AEGIS_RUNBOOK_DIR` (default `./runbooks`), which is not part of the wheel; point it at
a checkout of this repository or your own runbooks directory.

The release tag is also deployable as-is: see [Kubernetes deployment](#kubernetes-deployment).

Release tags are immutable: the `Protect release tags` ruleset rejects updates and deletions of
`v*` tags, so a published version cannot be moved. Every Monday at 09:00 UTC the `Weekly health
report` workflow opens an issue labeled `weekly-health` with the last seven days of workflow runs,
failures, open nightly smoke issues and the latest release.

The published image is `ghcr.io/underratedgitter/aegis:2.0.0` (also `:2.0` and `:2`). Compose
still builds locally, so the demo needs no registry access.

## Kubernetes deployment

[`deploy/k8s/base`](deploy/k8s/base) is a Kustomize base for the control plane and the two demo
services. It
assumes Prometheus and Loki already exist in the cluster (defaults:
`prometheus.monitoring.svc.cluster.local:9090` and `loki.monitoring.svc.cluster.local:3100`), stores
SQLite on a 1 GiB `ReadWriteOnce` claim, and terminates TLS at an NGINX ingress with a cert-manager
certificate.

```bash
kubectl create namespace aegis
kubectl -n aegis create secret generic aegis-secrets \
  --from-literal=AEGIS_API_KEY="$(openssl rand -hex 32)"
# Set your host in both deploy/k8s/configmap.yaml and deploy/k8s/ingress.yaml first.
kubectl apply -k deploy/k8s/base
kubectl -n aegis rollout status deploy/control
```

The control plane must run as exactly one replica: the incident engine and the SQLite writer are in
that process, so the Deployment uses `replicas: 1` with `strategy: Recreate`. The image tag in
`deploy/k8s/base/kustomization.yaml` is kept equal to the package version by
`tests/test_k8s_manifests.py`. Add `OPENAI_API_KEY`, `AEGIS_WEBHOOK_URL`/`AEGIS_WEBHOOK_SECRET`,
Slack or PagerDuty credentials to the `aegis-secrets` Secret; they are imported with `envFrom`. The
manifests use `exec` probes that call `127.0.0.1` inside the container, because kubelet HTTP probes
run from the node and Aegis rejects unknown `Host` headers; keep the ingress hostname in
`AEGIS_ALLOWED_HOSTS`. The demo services are included for a self-contained demo;
drop `demo-services.yaml` and point `CHECKOUT_URL` / `INVENTORY_URL` at real services otherwise.
Container logs go to stdout; ship them with your cluster's log collector, or run Promtail as a
DaemonSet, so Loki receives the JSONL access and fault logs.

### Monitoring

With kube-prometheus-stack installed, `kubectl apply -k deploy/k8s/monitoring` adds a
ServiceMonitor that scrapes the control plane and demo services on `/metrics`. It carries
`release: kube-prometheus-stack`; change that label to match your Prometheus
`serviceMonitorSelector`. The ServiceMonitor CRD must exist before you apply it.

For the staging namespace, apply `deploy/k8s/monitoring/overlays/staging` instead; it creates the
same ServiceMonitor in `aegis-staging` so it selects the staging Services. Prometheus must watch the
`aegis-staging` namespace for ServiceMonitors, which kube-prometheus-stack does by default.

### Staging overlay

[`deploy/k8s/overlays/staging`](deploy/k8s/overlays/staging) reuses the base with a separate
`aegis-staging` namespace, `staging.aegis.example.com` and a staging certificate, 7-day retention, a
512 MiB claim and `AEGIS_REMEDIATION_DRY_RUN=true`:

```bash
kubectl create namespace aegis-staging
kubectl apply -k deploy/k8s/overlays/staging
```

Use it as the template for another environment with its own host, issuer, retention and resources.

### Production overlay

[`deploy/k8s/overlays/production`](deploy/k8s/overlays/production) is the production template: the
`aegis` namespace, 90-day retention, real remediation, a 2 GiB claim, a larger control-plane
allocation and `aegis.example.com` with the production certificate issuer. Replace the placeholder
host, issuer, sizes and retention before applying it:

```bash
kubectl create namespace aegis
kubectl apply -k deploy/k8s/overlays/production
```

### Manifest smoke test

`.github/workflows/k8s-smoke.yml` runs a matrix of kind clusters for the base, staging and production
manifests. Each job builds the image from the checkout, loads it into its cluster, installs a default
storage class, applies the target manifest, waits for all three Deployments and checks `/healthz`,
`/readyz` and `/api/overview` through the control Service. It runs on every push and pull request,
nightly at 04:17 UTC, and on demand, so a manifest that cannot schedule or become ready fails CI.

## Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest -q
ruff check aegis tests scripts
mypy aegis --ignore-missing-imports
```

`make test`, `make test-cov`, `make lint`, `make format`, and `make typecheck` wrap the same tools; CI (`.github/workflows/tests.yml`) runs lint, type-check, and the test suite across Python 3.11–3.13. `tests/test_browser_smoke.py` drives the Settings notification controls in headless Chrome through Playwright; it skips when Playwright or Chrome/Chromium is unavailable.

To run the services locally without Docker:

```bash
# Terminal 1: inventory service
SERVICE_NAME=inventory PORT=8081 python3 -m aegis.service_main

# Terminal 2: checkout service (points to inventory on 8081)
PORT=8080 DEPENDENCY_URL=http://localhost:8081 python3 -m aegis.service_main

# Terminal 3: control plane (listens on default PORT 8000)
python3 -m aegis.control_main
```

Each service and control-plane process listens on `PORT` (default 8000) on `AEGIS_HOST` (default `0.0.0.0`; use `127.0.0.1` when running locally outside a container). The control plane reads `PROMETHEUS_URL` (default `http://localhost:9090`), `LOKI_URL` (default `http://localhost:3100`), the Prometheus and Loki credentials described under [Watch your own services](#watch-your-own-services), `AEGIS_CATALOG_PATH` (default empty, the bundled demo), `CHECKOUT_URL` (default `http://localhost:8080`), `INVENTORY_URL` (default `http://localhost:8081`), `AEGIS_DB_PATH` (default `./data/aegis.db`), `AEGIS_LOG_DIR` (default `./logs`), `AEGIS_RUNBOOK_DIR` (default `./runbooks`), `AEGIS_POLL_SECONDS` (default `5`), `AEGIS_RESOLUTION_CYCLES` (default `2`), `AEGIS_DETECTION_CYCLES` (default `2`), `AEGIS_BLIND_SECONDS` (default `300`, seconds; `0` disables the telemetry-blind incident), `AEGIS_REOPEN_COOLDOWN_SECONDS` (default `300`, seconds; `0` always opens a new incident), `AEGIS_SLO_TARGET` (default `0.995`), `AEGIS_SLO_WINDOW` (default `30m`), `AEGIS_SLO_BURN_THRESHOLD` (default `6.0`), `AEGIS_SLO_BURN_WINDOW` (default `2m`), `AEGIS_MAX_EVIDENCE` (default `100`), `AEGIS_SIGNAL_EVENT_INTERVAL` (default `60`, seconds; `0` records every poll), `AEGIS_RETENTION_DAYS` (default `30`, days; `0` keeps everything; see [Database and backups](#database-and-backups)), `AEGIS_CYCLE_TIMEOUT_SECONDS` (default `60`), `AEGIS_ENGINE_STALE_INTERVALS` (default `3`), `AEGIS_ENGINE_MAX_BACKOFF_SECONDS` (default `60`), `AEGIS_SHUTDOWN_GRACE_SECONDS` (default `10`, at most `15`; see [Engine supervision](#engine-supervision)), `OPENAI_MODEL` (default `gpt-4.1-mini`), `AEGIS_API_KEY`, `AEGIS_RATE_LIMIT_MAX` (default `100`), `AEGIS_RATE_LIMIT_MUTATION_MAX` (default `30`), `AEGIS_RATE_LIMIT_WINDOW` (default `60`), `AEGIS_AUTH_FAIL_MAX` (default `10`), `AEGIS_AUTH_FAIL_WINDOW` (default `60`), `AEGIS_MAX_BODY_BYTES` (default `65536`), `AEGIS_CORS_ORIGINS` (default empty, same-origin only), `AEGIS_ALLOWED_HOSTS` (default empty; extra Host header names), `AEGIS_WEBHOOK_URL` / `AEGIS_WEBHOOK_SECRET` (default empty; signed notifications), `AEGIS_WEBHOOK_TIMEOUT_SECONDS` (default `3`), `AEGIS_WEBHOOK_MAX_ATTEMPTS` (default `3`, at most `5`), `AEGIS_WEBHOOK_BACKOFF_MS` (default `250`), `AEGIS_SLACK_WEBHOOK_URL`, `AEGIS_PAGERDUTY_ROUTING_KEY`, `AEGIS_PAGERDUTY_EVENTS_URL` (default `https://events.pagerduty.com/v2/enqueue`), `AEGIS_WEBHOOK_PAUSE_WINDOWS` / `AEGIS_SLACK_PAUSE_WINDOWS` / `AEGIS_PAGERDUTY_PAUSE_WINDOWS` (default empty; per-destination daily `HH:MM-HH:MM` windows), `AEGIS_NOTIFICATION_TIMEZONE` (default `UTC`; an IANA zone such as `Europe/Berlin` that those windows are read in), and the `AEGIS_REMEDIATION_*` settings (dry run, attempts, backoff, timeout, rate limit, verification window and allowlist) described under [Remediation safety](#remediation-safety); see `aegis/settings.py` and [HTTP hardening](#http-hardening). Malformed values abort startup with an error naming the variable. If you reuse the Compose Prometheus, it is published on host port 9091, so set `PROMETHEUS_URL=http://localhost:9091`.

## Reliability

The engine is built to keep running when its dependencies do not.

- **Timeouts and retries.** Prometheus queries use a 1 s connect and 3 s read timeout. They are idempotent reads, so transport errors and HTTP 429/502/503/504 are retried up to 3 attempts in total, with 0.25 s then 0.5 s backoff. After a query exhausts its retries, further Prometheus queries fail fast for 10 s instead of each waiting out the full retry budget. The services' admin API (remediation) uses a 2 s connect and a configurable read timeout (`AEGIS_REMEDIATION_TIMEOUT_SECONDS`, default 5) and is retried with exponential backoff; see [Remediation safety](#remediation-safety).
- **Circuit breakers.** Prometheus and Loki fail fast for 10 s after a failed call (Prometheus: after a query exhausts its retries), and the LLM is skipped for 60 s after 3 consecutive failures (local investigation is used meanwhile; `fallback_reason` says "circuit open"). After the cooldown one probe call decides whether the breaker closes. Breaker states are shown in `/api/engine/status`, the Settings view and `aegis_breaker_open`.
- **Outages do not close incidents.** If a rule's Prometheus query fails, the engine skips it: the anomaly baseline is not updated, no healthy cycle is counted, and the incident gets one `telemetry_unavailable` event. Incidents only auto-resolve after consecutive successful, below-threshold readings.
- **No flapping.** A rule must breach for `AEGIS_DETECTION_CYCLES` consecutive cycles (default 2) before an incident opens, and an open incident resolves only after `AEGIS_RESOLUTION_CYCLES` consecutive healthy cycles, so a value oscillating around its threshold neither opens nor closes anything. A cycle where the signal cannot be read breaks the breach streak.
- **Empty is not healthy.** An empty Prometheus result counts as healthy only while the checkout target answers scrapes (the `checkout_down` rule, which needs a scrape job named `checkout` as in `observability/prometheus.yml`); otherwise the signal is "unavailable" and, like an error, never resolves an incident. A checkout target that stops answering scrapes opens a `service:checkout` incident. If any signal stays unavailable for `AEGIS_BLIND_SECONDS` (default 300), one `telemetry:blind` incident lists the blind rules; it skips the investigator and resolves when the signals return. A stopped checkout is not blindness: when Prometheus confirms the target is down, the series that vanished with it do not count towards the blind timer (the `service:checkout` incident already says so). `IncidentEngine.signal_states` holds each rule's latest state (`ok`, `breaching`, `unavailable`).
- **One incident per root cause.** Evaluation cycles are serialised, so concurrent or manual runs cannot open duplicates, and correlation reads the database, so restarts cannot either. Checkout symptoms stay attached to an open `dependency:inventory` incident until the dependency errors fall to half the threshold. A root cause that returns within `AEGIS_REOPEN_COOLDOWN_SECONDS` (default 300) of resolving reopens that incident (a `reopened` event) instead of opening a new one; `closed` incidents are never reopened. When a higher-severity rule fires on an incident that is already active (for example `checkout_down`, high, after `checkout_p95_latency`, medium) the incident takes the higher severity and that rule's title and records a `severity_raised` event; severity never goes back down while the incident is active.
- **Anomaly scores stay sane.** The z-score detector needs at least 2 (default 5) samples, ignores NaN, infinite and absurdly large values, treats float noise on a flat baseline as no change, and stores an outlier at the threshold rather than its full size so one huge spike cannot mask the next real one.
- **No fix for what a fix cannot reach.** `telemetry:blind` incidents and incidents whose latest signal is `checkout_down` get an investigation without a recommendation (the LLM is not asked) and stay `open` for an operator; approving or executing one that already had a recommendation answers HTTP 409.
- **Verification reads like detection.** After a remediation, an empty result counts as cleared only while checkout answers scrapes; an unreadable or empty-without-liveness signal is never "cleared", so with Prometheus down (breaker open) the verification ends `unverified` and the incident is escalated instead of being reported fixed. `aegis_remediation_executions_total` counts `executed`, `failed`, `dry_run`, `verified` and `escalated`.
- **Blind engine is degraded.** While any signal is unreadable the engine reports `degraded` (reason lists the signals) even though its loop is healthy, and `/api/engine/status` exposes every signal's state under `signals`.
- **One failure does not stop the loop.** Each rule is evaluated independently; engine errors are logged (with traceback) and the next cycle runs after `AEGIS_POLL_SECONDS` (minimum 1 s). A crashed investigation records an `agent_error` event and returns the incident to `open`. Incidents left in `investigating` by a restart are investigated again at startup.
- **Bounded LLM investigator.** With `OPENAI_API_KEY` set, each request times out after 20 s (one SDK retry), the whole investigation has a 60 s budget, at most 6 tool rounds with 8 tool calls each, tool results are cut to 8,000 characters and the whole prompt to 60,000. Any breach, malformed answer, or recommendation outside the remediation allowlist falls back to the local investigator, and the reason is stored as `fallback_reason`. Tool errors are returned to the model rather than aborting. Logs, metrics and runbooks are treated as untrusted input: the system prompt says so, the metrics tool takes only the names of Aegis's own queries (no PromQL), the logs tool returns just `ts`, `level`, `service`, `message`, `status`, `duration_ms`, `fault` and `dependency` (values cut to 200 characters; request ids and routes are left out), `read_runbook` accepts only the runbooks that exist, and `find_similar_incidents` takes only a limit and returns finished incidents with the same root cause. Client-supplied `X-Request-Id` values are kept only if they are 1-64 characters of letters, digits, `.`, `_` or `-`. `fallback_reason` holds the error class (and HTTP status), not library error text.
- **No stuck incidents.** An `open` incident resolves after `AEGIS_RESOLUTION_CYCLES` quiet cycles. A `recommendation_pending` incident whose signal has also been quiet that long resolves too, with a `recommendation_expired` event, because nobody needs to approve a fix for a problem that is gone; an approval that lands first wins. `investigating`, `approved` and `executing` incidents never auto-resolve: an approved action is an operator's committed decision and an executing one is mid-flight, so they stay until executed or closed with `POST /api/incidents/{id}/resolve`. An unreadable signal never expires or resolves anything.
- **Quiet timelines.** The engine appends evidence on every poll, but an open incident's timeline gets a "Signal still active" event only when a rule starts firing for that incident or at most once per `AEGIS_SIGNAL_EVENT_INTERVAL` seconds (default 60) per rule, so a long incident does not add two events every 5 s poll. The evidence history (bounded by `AEGIS_MAX_EVIDENCE`) is unaffected.
- **No lost updates.** Investigation results, approvals and remediation results are merged into the incident under the store lock, so evidence appended while they run is kept, and two concurrent approvals cannot both succeed (the second gets HTTP 409).
- **Remediation failures are explicit.** A failed Execute records a `remediation_failed` event that says whether the target may have applied the request (for example after a read timeout), then returns the incident to `approved` so an operator can check and retry.
- **Notifications never block.** Webhook delivery runs on one bounded background queue (100 events), retries transport errors, HTTP 5xx and 429 with exponential backoff, and drops events with a warning if a receiver stops reading. The engine and request path only enqueue.

These limits are constants in `aegis/telemetry.py`, `aegis/agent.py`, `aegis/remediation.py` and `aegis/notifications.py`.

## Remediation safety

Executing a fix is the one place Aegis changes state, so it is guarded in layers. All settings below are read by the control plane, validated at startup, and passed through Compose with the same defaults.

- **At most once per approval.** Each approval has an idempotency key (a hash of the incident, the approval time and the approved recommendation). The key is stored in the `remediation_executions` table *before* the service is called, and its outcome is recorded afterwards. Pressing Execute twice, a client retry or two concurrent requests call the service once; a repeat after success returns HTTP 200 with `status: already_executed` and the recorded result. A new approval is a new key. The table is created with `CREATE TABLE IF NOT EXISTS`, so an existing database upgrades in place on the next start.
- **Restart mid-execution.** On startup an execution that was in flight becomes `unknown` and the incident returns to `approved`; one whose success was recorded but not applied to the incident is completed. Execute on an `unknown` attempt does not blindly repeat it: if the triggering signal has cleared it is recorded as applied, if the signal still fires one new attempt is made, and if Prometheus cannot be read the request is refused until it can.
- **Retries and timeouts.** The admin call is retried up to `AEGIS_REMEDIATION_MAX_ATTEMPTS` times (default 3, at most 10) with exponential backoff starting at `AEGIS_REMEDIATION_BACKOFF_MS` (default 500, capped at 10 s) for connection errors, timeouts and HTTP 5xx. A 4xx rejection is never retried. This is safe because both actions are declarative on the service (clear this fault, scale to N). The read timeout is `AEGIS_REMEDIATION_TIMEOUT_SECONDS` (default 5).
- **Two different failures.** If the service never accepted the action the response is HTTP 502, the incident returns to `approved`, and the audit entry (`execute_failed`) lists every attempt and whether the action may have been applied. If the action succeeded but the problem persists, the response was HTTP 200 and the verification below escalates it.
- **Verification.** After a successful action Aegis re-reads the alert rules that fired for the incident every `AEGIS_REMEDIATION_VERIFY_INTERVAL` seconds (default 5) for up to `AEGIS_REMEDIATION_VERIFY_SECONDS` (default 180, longer than the 2 m rate windows in the alert queries; `0` turns verification off). When every signal has been below its threshold for `AEGIS_RESOLUTION_CYCLES` consecutive checks the remediation is `verified` (`remediation_verified` event). If the window ends with the signal still firing (`failed`) or unreadable (`unverified`), the incident is raised to `critical` and gets a `remediation_escalated` event. The incident status stays `open` throughout, so it auto-resolves as usual when the signal clears and can be re-investigated; the outcome lives in `data.remediation.verification` and is shown as a badge in the UI. A restart resumes verifications that were still running.
- **Guardrails.** `AEGIS_REMEDIATION_ALLOWED_ACTIONS` (default all four of `checkout:clear_fault,checkout:scale_simulation,inventory:clear_fault,inventory:scale_simulation`, or with a [service catalog](#watch-your-own-services) every catalog service that has an `admin_url`) is a per-target action allowlist, enforced at approval and again at execution; faults are additionally limited per target and scale is an integer from 1 to 3 (booleans and fractions are rejected). At most one execution may be in flight per target, and at most `AEGIS_REMEDIATION_MAX_PER_WINDOW` (default 5) executions per target per `AEGIS_REMEDIATION_WINDOW_SECONDS` (default 300) are allowed; beyond that Execute returns HTTP 429 with `Retry-After`. Attempts known not to have been applied do not count towards the limit.
- **Dry run.** With `AEGIS_REMEDIATION_DRY_RUN=true` Execute runs every check, records a `remediation_dry_run` event and returns `status: dry_run` with the endpoint and payload it would have called; nothing is sent and the incident stays `approved`.
- **Audit trail.** Every Execute outcome is an entry in `GET /api/audit` with the incident, approver, action, target, idempotency key and attempts: `execute`, `execute_replayed`, `execute_failed`, `execute_refused` (with a `reason`), `execute_dry_run`, plus `remediation_verified` and `remediation_escalated`. Manual `investigate`, `engine_run_once`, `approve`, `batch_approve` and `chaos_inject` calls are audited too. The audit log is the `audit_log` table in the database: entries survive restarts, are never pruned by retention and are never capped, and each one carries the caller's `client_ip` and `request_id` (the `X-Request-Id` header, or the one Aegis generated) when the entry was written while handling a request; entries written by background verification have neither. If the database refuses an audit write the error is logged and the request still completes, because the action has already happened.

## Webhook notifications

Set `AEGIS_WEBHOOK_URL` and a secret of at least 16 characters to send signed notifications for `incident.opened`, `incident.resolved` and `incident.escalated`. Delivery runs on a bounded background queue: the engine and request path never wait for the receiver, at most 100 events are queued, and a failed delivery is retried up to `AEGIS_WEBHOOK_MAX_ATTEMPTS` times with exponential backoff for transport errors, HTTP 5xx and 429. A 4xx response is not retried.

Every request has:

| Header | Value |
|---|---|
| `X-Aegis-Event` | `incident.opened`, `incident.resolved` or `incident.escalated` |
| `X-Aegis-Delivery` | A unique delivery id |
| `X-Aegis-Timestamp` | Unix seconds |
| `X-Aegis-Signature` | `sha256=<HMAC-SHA256(secret, timestamp + "." + raw body)>` |

The body is JSON with `event`, `delivery_id`, `occurred_at`, and a summary `incident` (`id`, `title`, `severity`, `status`, `root_cause_key`, `first_seen`, `resolved_at`). Escalations add `verification` and `rules`; resolutions add `resolution` (`automatic` or `manual`) and, for manual resolutions, `approver` and `note`.

Verify the signature against the raw body before trusting it, and reject timestamps older than a few minutes to limit replay:

```python
import hashlib, hmac
expected = "sha256=" + hmac.new(
    secret.encode(), f"{timestamp}.".encode() + raw_body, hashlib.sha256
).hexdigest()
hmac.compare_digest(expected, signature)
```

The URL is operator-configured, not user-supplied. The notifier sends only the incident summary above, never logs, evidence, or the API key. The Settings view shows each destination's delivered/failed/dropped counts, last success and failure times, queue depth and worker state, plus a **Test** button and **Pause**/**Resume** control for each destination, a **Resume all** action when anything is paused, and inline test status (queued, delivered, failed, or dropped). A bounded **Recent deliveries** log shows the newest 20 outcomes (the database keeps 200), can be filtered by destination, result, and date, and can be exported as CSV. The top bar summarizes whether notifications are online, partially paused, fully paused, stopped, or off. The same data is at `GET /api/notifications/status`, `GET /api/notifications/history`, and `aegis_notification_deliveries_total{destination,result}` is exported at `/metrics`.

Pausing affects new deliveries only; events already on the bounded queue still drain. Pause state is stored in SQLite and restored before the notification worker starts. Test sends and pause/resume changes require `AEGIS_API_KEY` when one is configured, are rate-limited like other mutations, and are recorded in the audit log. A PagerDuty test sends a resolve with a throwaway dedup key rather than opening a real incident.

`AEGIS_WEBHOOK_PAUSE_WINDOWS`, `AEGIS_SLACK_PAUSE_WINDOWS` and `AEGIS_PAGERDUTY_PAUSE_WINDOWS` add per-destination daily quiet windows, such as `22:00-07:00` or `22:00-07:00,12:00-12:30`. Windows may cross midnight and are wall-clock times in `AEGIS_NOTIFICATION_TIMEZONE` (default `UTC`, any IANA zone such as `Europe/Berlin`), so the windows stay right across DST changes. New notifications and test sends for that destination are suppressed during its window, while already-queued events drain. The Settings view can save different hours per destination; saved hours are stored in SQLite, apply immediately, survive restarts, and override the configured value until **Use configured** resets them. The Settings view and top bar show which destinations are scheduled, their windows, and the timezone they are read in.

### Slack and PagerDuty adapters

Set `AEGIS_SLACK_WEBHOOK_URL` to a Slack incoming-webhook URL to post a short message for each event. Set `AEGIS_PAGERDUTY_ROUTING_KEY` to an Events API v2 integration key to send `trigger` events for opens/escalations and a matching `resolve` for resolutions; `AEGIS_PAGERDUTY_EVENTS_URL` defaults to `https://events.pagerduty.com/v2/enqueue`. Both adapters share the bounded queue, retry policy, and incident summary fields with the generic webhook, and both are disabled by default.

PagerDuty deduplicates on `aegis-<incident id>`, so a resolution closes the alert opened for that incident. Escalations use the same deduplication key and are marked critical when the incident is critical. Slack text is escaped so incident titles or resolution notes cannot inject a channel mention. These endpoints authenticate themselves through their URL or routing key; unlike the generic webhook, their requests are not HMAC-signed. The generic webhook remains available alongside them.

### Webhook receiver demo

`scripts/webhook_receiver.py` verifies the same signature locally and prints each event:

```bash
# Terminal 1: receive on the host
AEGIS_WEBHOOK_SECRET=0123456789abcdef python3 scripts/webhook_receiver.py

# Terminal 2: point Aegis at it, then start the stack
# Add to .env:
# AEGIS_WEBHOOK_URL=http://host.docker.internal:9099/aegis
# AEGIS_WEBHOOK_SECRET=0123456789abcdef
make start
```

Inject a fault (for example `python3 scripts/chaos.py --service inventory --fault dependency --duration 60`) and the receiver prints the opened and resolved events. The control container reaches the host as `host.docker.internal`; Compose includes the `host-gateway` mapping. The receiver binds `127.0.0.1` by default, so for the Compose demo pass `--host 0.0.0.0` (only on a trusted network), or run the control plane locally and keep the default loopback bind. A missing, stale, or invalid signature is rejected with HTTP 401 before the body is trusted.

## Operations

### Containers

- The image runs as the unprivileged user `aegis` (uid 10001), installs runtime dependencies only, and has a built-in `HEALTHCHECK` on `/healthz`.
- Compose runs the Aegis containers with a read-only root filesystem (`/tmp` is a tmpfs), all Linux capabilities dropped, `no-new-privileges`, an init process, rotated container logs (10 MB x 3), and `restart: unless-stopped`. Every Aegis module logs JSON (INFO and above, with exception text and the process's service name); the demo services also write `LOG_PATH` as JSONL, rotated at 10 MB with 3 backups. Promtail keeps its read positions on the `promtail-data` volume, so recreating the container does not re-ship old logs to Loki. Checkout waits for a healthy inventory; the control plane waits for healthy checkout, inventory and Prometheus, and for Loki to start (the Loki image is distroless and has no health check; `/readyz` reports it).
- Compose passes `AEGIS_CORS_ORIGINS`, `AEGIS_ALLOWED_HOSTS`, `AEGIS_AUTH_FAIL_MAX`, `AEGIS_AUTH_FAIL_WINDOW` and `AEGIS_MAX_BODY_BYTES` to all three Aegis containers and `AEGIS_SIGNAL_EVENT_INTERVAL`, `AEGIS_RETENTION_DAYS`, `AEGIS_DETECTION_CYCLES`, `AEGIS_BLIND_SECONDS`, `AEGIS_REOPEN_COOLDOWN_SECONDS`, `AEGIS_CYCLE_TIMEOUT_SECONDS`, `AEGIS_ENGINE_STALE_INTERVALS`, `AEGIS_ENGINE_MAX_BACKOFF_SECONDS` and `AEGIS_SHUTDOWN_GRACE_SECONDS` plus the `AEGIS_REMEDIATION_*` settings to the control plane, as well as `AEGIS_MAX_EVIDENCE`, `AEGIS_RATE_LIMIT_MAX`, `AEGIS_RATE_LIMIT_MUTATION_MAX` and `AEGIS_RATE_LIMIT_WINDOW`, each with the default from `aegis/settings.py`; set them in the shell or `.env`. `tests/test_compose_env.py` derives the expected list from the `Settings` fields, so a new setting without a passthrough fails the suite.
- Third-party images are pinned to explicit versions in `docker-compose.yml`; bump them deliberately.
- Upgrading an existing stack: volumes created by an earlier (root) image are not writable by uid 10001. Fix ownership once:

  ```bash
  docker compose run --rm --no-deps --user root --cap-add CHOWN control chown -R aegis:aegis /data /var/log/aegis
  ```

### Graceful shutdown

On `SIGTERM` (`docker compose stop`/`down`) uvicorn drains open requests for up to 10 s, then the control plane stops the incident engine: an in-flight evaluation cycle gets `AEGIS_SHUTDOWN_GRACE_SECONDS` (default 10) to finish and is then abandoned, in-flight investigations are awaited for the same window plus 5 s, and only then the database is closed (checkpointing the WAL). An incident left in `executing` by an abandoned or killed process is returned to `approved` at the next startup. Compose allows 30 s (`stop_grace_period`) before `SIGKILL`.

### Engine supervision

The engine loop cannot silently die or stall. Each evaluation cycle runs under a timeout (`AEGIS_CYCLE_TIMEOUT_SECONDS`, default 60); a cycle that raises or overruns is logged and counted as a failure, and the loop carries on. A cycle that overran is abandoned, and no new cycle starts until it ends, so two cycles never run at once. After consecutive failures the pause between cycles doubles each time, from `AEGIS_POLL_SECONDS` up to `AEGIS_ENGINE_MAX_BACKOFF_SECONDS` (default 60), and returns to the poll interval after one success.

The heartbeat is the time of the last successful cycle. The engine is `degraded` while cycles are failing, and `stalled` (readiness 503) when there has been no success for `AEGIS_ENGINE_STALE_INTERVALS` poll intervals plus one cycle timeout (default 3 x 5 s + 60 s = 75 s). The top-bar engine pill and the Settings view show the state, the reason, the last error and the breakers.

### Fault-injection proof

`make e2e-reliability` (`scripts/e2e_reliability.sh`) builds a separate Compose project (default `aegis-rel`, host ports `E2E_PORT_BASE` to +5, default 8140-8145, never the default project) and injects real faults: a latency fault walked through investigation, approval, a double execute, verification and auto-resolve; a dependency fault; Prometheus down mid-incident; Loki down; control restarted mid-execution and mid-verification; checkout stopped; control killed with SIGKILL under load. It exits non-zero if any check fails and removes the project afterwards (`E2E_KEEP=1` keeps it). It needs Docker Compose v2.24+, `curl` and `jq`, and takes about 25 minutes.

### Database and backups

Incident history lives in SQLite at `AEGIS_DB_PATH` (Compose: the `aegis-data` volume at `/data`). It runs in WAL mode with `synchronous=NORMAL` and a 10 s busy timeout, so reads do not block the engine and brief lock contention is retried instead of failing.

The schema is versioned with `PRAGMA user_version`. On startup the control plane applies any missing migrations from `MIGRATIONS` in `aegis/storage.py`, each in its own transaction, so a database written by an older release upgrades in place and a failed migration leaves it untouched. A database whose version is newer than the running build is refused rather than opened. Take a `make backup` before upgrading a production volume.

**Retention.** Resolved and closed incidents, together with their timeline events and remediation executions, are deleted once they finished more than `AEGIS_RETENTION_DAYS` days ago (default 30; `0` keeps everything). The engine prunes at most once an hour, in one transaction, and a failed prune is logged and retried without failing the cycle. Active incidents and the audit log are never pruned. `aegis_remediation_executions_total` is computed from the stored events, so it drops when old incidents are pruned; Prometheus reads that as a counter reset. `GET /api/incidents/{id}` returns the latest 100 events plus `events_total` (`?events_limit=` up to 1000, and `?events_before=<event id>` for the page before).

Back it up while the stack is running (do not copy the `.db` file by hand: with WAL it is incomplete without its `-wal` file):

```bash
make backup    # writes ./backups/aegis-<UTC timestamp>.db, integrity-checked
```

This uses SQLite's online backup API via `python -m aegis.backup_main [DEST]` (default destination: `backups/aegis-<timestamp>.db` next to `AEGIS_DB_PATH`; an existing file is never overwritten). Outside Docker, run the same command with `AEGIS_DB_PATH` set, or use `sqlite3 aegis.db ".backup 'copy.db'"`.

Restore by stopping the control plane, replacing the database, and starting it again:

```bash
docker compose stop control
docker compose run --rm --no-deps -v "$PWD/backups:/restore:ro" control sh -c \
  'rm -f /data/aegis.db-wal /data/aegis.db-shm && cp /restore/aegis-<timestamp>.db /data/aegis.db'
docker compose start control
```

## Safety model and design decisions

1. The agent is a copilot, not a captain. Recommendations are auditable proposals; execution requires a named approver and a second API call.
2. Correlation is explicit. Each signal names a root-cause key in the service catalog, and dependency evidence can rewrite a service's symptoms to its dependency (checkout symptoms to `dependency:inventory` in the demo).
3. Evidence is first-class. Every investigation stores the metrics query/value, log observations, runbook excerpt, and tool names used.
4. The fallback investigator is intentional. A demo should work in a clean environment, while the LLM path is a replaceable reasoning layer rather than a hidden dependency.
5. The chaos surface is bounded. It can stress only this demo's own process and service state; there is no arbitrary command or infrastructure mutation API.

## Troubleshooting

### `python: command not found`

Activate the project environment:

```bash
source .venv/bin/activate
```

Or call its interpreter directly:

```bash
.venv/bin/python scripts/smoke.py --count 100
```

### Choose a Grafana port

```bash
GRAFANA_PORT=3002 make start
```

An explicit port is used as given and is not saved to `.env`; automatically chosen ports are (see [Run Aegis](#run-aegis)).

### Inspect or stop the stack

```bash
docker compose logs -f control checkout inventory
make down
```

## Current scope

This repository provides dashboard and API-based incident visibility. Email and mobile notifications are not included; signed webhooks and Slack/PagerDuty adapters are. The demo uses simulated faults and simulated scaling instead of changing real infrastructure.

## License

Aegis is released under the [MIT License](LICENSE).
