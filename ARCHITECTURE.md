# Aegis Architecture & Security Analysis

## 🏗️ System Architecture

```mermaid
flowchart TB
    subgraph User["👤 User / Operator"]
        UI["Web Dashboard<br/>:8000"]
        CLI["CLI / API Client"]
    end

    subgraph ControlPlane["🧠 Control Plane (FastAPI)"]
        API["REST API<br/>/api/*"]
        Engine["Incident Engine<br/>Background Thread"]
        Agent["Agent Investigator<br/>Local + LLM"]
        Remediation["Remediation Executor<br/>Bounded Actions"]
    end

    subgraph Storage["💾 Storage"]
        SQLite[("SQLite<br/>aegis.db")]
        Runbooks["Runbooks<br/>*.md files"]
        Logs["JSONL Logs<br/>checkout.jsonl<br/>inventory.jsonl"]
    end

    subgraph DemoServices["🎪 Demo Services"]
        Checkout["Checkout Service<br/>host :8080"]
        Inventory["Inventory Service<br/>host :8081"]
    end

    subgraph Observability["📊 Observability Stack"]
        Prometheus["Prometheus<br/>:9090 (host :9091)"]
        Grafana["Grafana<br/>:3001"]
        Loki["Loki<br/>:3100"]
        Promtail["Promtail<br/>Log Shipper"]
    end

    subgraph Chaos["🎲 Chaos Engine"]
        FaultState["Fault State<br/>In-Memory"]
        CPUBurn["CPU Burner<br/>Bounded Thread"]
    end

    UI --> API
    CLI --> API
    API --> Engine
    API --> Agent
    API --> Remediation
    Engine --> Prometheus
    Engine --> SQLite
    Agent --> Prometheus
    Agent --> Logs
    Agent --> Runbooks
    Agent --> SQLite
    Remediation --> Checkout
    Remediation --> Inventory
    Checkout --> Inventory
    Checkout --> Logs
    Inventory --> Logs
    Logs --> Promtail
    Promtail --> Loki
    Prometheus --> Grafana
    Loki --> Grafana
    FaultState --> Checkout
    FaultState --> Inventory
    CPUBurn --> FaultState
```

## 🔌 API Endpoints

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| `GET` | `/` | Web dashboard | No |
| `GET` | `/healthz` | Liveness | No |
| `GET` | `/readyz` | Readiness: database, engine, Prometheus, Loki | No |
| `GET` | `/metrics` | The control plane's own Prometheus metrics | No |
| `GET` | `/api/engine/status` | Engine heartbeat and backend circuit breakers | Yes |
| `GET` | `/api/notifications/status` | Per-destination delivery health and queue state | Yes |
| `GET` | `/api/notifications/history` | Recent delivery outcomes for the Settings log | Yes |
| `GET` | `/api/notifications/history/export` | Download the filtered delivery log as CSV | Yes |
| `POST` | `/api/notifications/history/clear` | Clear the Settings delivery log | Yes |
| `POST` | `/api/notifications/test` | Queue a synthetic test delivery | Yes |
| `POST` | `/api/notifications/resume-all` | Resume every configured destination | Yes |
| `POST` | `/api/notifications/{destination}/windows` | Save or reset one destination's daily quiet windows | Yes |
| `POST` | `/api/notifications/{destination}/pause` | Pause new deliveries to one destination | Yes |
| `POST` | `/api/notifications/{destination}/resume` | Resume deliveries to one destination | Yes |
| `GET` | `/api/overview` | Dashboard overview | Yes |
| `GET` | `/api/incidents` | List incidents (paginated) | Yes |
| `GET` | `/api/incidents/export` | Export as JSON/CSV | Yes |
| `GET` | `/api/incidents/{incident_id}` | Get incident detail | Yes |
| `GET` | `/api/incidents/{incident_id}/postmortem` | Markdown postmortem for a resolved or closed incident | Yes |
| `POST` | `/api/incidents/{incident_id}/investigate` | Trigger investigation | Yes |
| `POST` | `/api/incidents/{incident_id}/approve` | Approve remediation | Yes |
| `POST` | `/api/incidents/{incident_id}/execute` | Execute approved fix | Yes |
| `POST` | `/api/incidents/{incident_id}/resolve` | Close an incident manually with a note | Yes |
| `POST` | `/api/incidents/batch/approve` | Approve the listed incidents | Yes |
| `POST` | `/api/chaos` | Inject chaos fault | Yes (503 while no key is set) |
| `GET` | `/api/catalog` | Services, SLO and mode (demo or catalog) the control room adapts to | Yes |
| `GET` | `/api/license` | Trial or license state of this installation (never the key; nothing is enforced from it) | Yes |
| `GET` | `/api/ai` | Where AI requests go (host name only, never the key) | Yes |
| `GET` | `/api/setup/status` | Setup page: Prometheus and Loki reachability, scrape jobs, catalog mode, key and destinations | Yes |
| `POST` | `/api/setup/catalog` | Setup page: render a starter catalog as text for the chosen services (writes nothing) | Yes |
| `GET` | `/api/metrics` | Metric snapshot | Yes |
| `GET` | `/api/logs` | Recent logs | Yes |
| `GET` | `/api/runbooks` | List runbooks | Yes |
| `GET` | `/api/audit` | Audit log | Yes |
| `GET` | `/api/audit/export` | Stream audit metadata as JSON or CSV for an inclusive UTC date range | Yes |
| `GET` | `/api/me` | The caller's principal, role and permissions | Yes |
| `GET` | `/api/principals` | Named principals and roles (never tokens) | Yes |
| `POST` | `/api/principals` | Create a principal; returns its token once | Yes |
| `POST` | `/api/principals/{principal_id}/disable` | Stop a principal's token from authenticating | Yes |
| `POST` | `/api/principals/{principal_id}/enable` | Re-enable a disabled principal | Yes |
| `POST` | `/api/principals/{principal_id}/rotate` | Replace a principal's token | Yes |
| `POST` | `/api/principals/{principal_id}/audit-identity/erase` | Delete the client addresses recorded in the audit log for a principal (admin) | Yes |
| `POST` | `/api/engine/run-once` | Force engine cycle | Yes |
| `GET` | `/auth/login` | Start OIDC single sign-on (404 unless `AEGIS_OIDC_ISSUER` is set) | No |
| `GET` | `/auth/callback` | Finish OIDC single sign-on and open a session | No |
| `POST` | `/auth/logout` | End the session (needs the session's CSRF token) | No |
| `POST` | `/api/v1/alertmanager` | Alertmanager webhook receiver: firing alerts open or refresh incidents, resolved ones close them | Yes |

"Yes" means a bearer token is required whenever `AEGIS_API_KEY` is set: every `/api` route, reads included, because incidents, logs and metrics are customer data. The token is either the shared `AEGIS_API_KEY`, which authenticates as an admin, or a named principal's token, which grants only its role (`auditor`, `viewer`, `responder`, `approver` or `admin`). With `AEGIS_OIDC_ISSUER` set, a single sign-on session cookie is accepted in place of a token (writes also need its `X-CSRF-Token`), and the `/auth/*` routes are open because they perform the sign-in itself; see [docs/sso.md](docs/sso.md). The UI shell, `/healthz`, `/readyz`, `/metrics` (the control plane's own health; `AEGIS_METRICS_TOKEN` can require its own bearer token) and the OpenAPI docs stay open. With no key the demo runs open (and logs a security warning), except fault injection, which stays disabled. Every request must also carry an allowed `Host` header (`AEGIS_ALLOWED_HOSTS`).

## 🔄 Incident Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Open: Alert fires
    Open --> Investigating: Engine creates incident
    Investigating --> RecommendationPending: Agent completes investigation
    RecommendationPending --> Approved: Operator approves the reviewed revision
    Approved --> RecommendationPending: Different fix proposed, or destination changed
    Approved --> Open: Remediation executed
    Open --> Resolved: 2+ healthy cycles
    Resolved --> [*]

    note right of Open
        Multiple signals with same
        root_cause_key correlate
        into one incident
    end note

    note right of Approved
        Requires explicit human
        approval before execution
    end note
```

## 🔒 Security Analysis

### ✅ Strengths

| Area | Implementation |
|------|----------------|
| **SQL Injection** | Parameterized queries throughout `storage.py` |
| **Path Traversal** | `Path(slug).name` in `_read_runbook()` |
| **Timing Attacks** | `hmac.compare_digest()` for API key comparison |
| **Auth on state changes** | `AEGIS_API_KEY` guards every mutating control-plane route; demo `/admin/*` routes require the separate `AEGIS_SERVICE_KEY` (never the admin key) and fail closed when it is unset |
| **Role separation** | Principal tokens are checked against a deny-by-default permission matrix. Auditors can only read and export incidents and the audit log, viewers cannot respond, responders cannot approve or execute, and principals, chaos and notification settings are admin-only |
| **Bounded memory** | Audit buffer and rate-limit buckets are capped and evicted |
| **Input Validation** | Pydantic models with regex patterns for fault types |
| **Remediation Safety** | Allowlist-based actions, no shell/Docker access |
| **Thread Safety** | `threading.RLock()` on all SQLite operations |
| **Request IDs** | UUID-based tracking for debugging; a client-supplied `X-Request-Id` is kept only if it is 1-64 plain characters |
| **DNS rebinding** | The `Host` header must be `localhost`, `127.0.0.1`, a Compose service name or listed in `AEGIS_ALLOWED_HOSTS` |
| **Browser hardening** | CSP, `X-Frame-Options`, `nosniff` and `Referrer-Policy` on every response; HSTS over HTTPS |
| **Error text** | Clients get the error class and HTTP status; detail (with URL credentials removed) stays in the server log |
| **LLM input** | Logs, metrics and runbooks are marked untrusted in the prompt; the metrics tool takes named queries only and the logs tool returns selected, truncated fields |
| **Webhook authenticity** | HMAC-SHA256 over the timestamp and raw body; a secret is required when a URL is set, and only incident summary fields leave the process. The Slack, PagerDuty, Opsgenie, Teams and email adapters use their own endpoint or SMTP credentials and the same summary fields; the email subject is one line whatever the title holds, and SMTP credentials are refused over an unencrypted connection |

### ⚠️ Risks & Mitigations

| Risk | Severity | Mitigation |
|------|----------|------------|
| **Demo services' `/admin/*` require an API key** | Mitigated | `AEGIS_SERVICE_KEY` is required, and the services never receive `AEGIS_API_KEY`, so a compromised service holds no control-plane credential; Compose publishes all ports on `127.0.0.1` by default |
| **Grafana anonymous admin** | Fixed | Anonymous access is disabled and Grafana binds to loopback by default |
| **CORS** | Mitigated | Off by default (same-origin only); `AEGIS_CORS_ORIGINS` lists explicit origins, wildcards are rejected and credentials are never allowed |
| **In-memory rate limiting** | Low (single instance) | Separate read and mutation budgets per named principal (per client address for the shared key and unauthenticated requests); use a shared store for multi-instance deployments |
| **No HTTPS enforcement** | Low | Handle at reverse proxy (nginx/traefik) |
| **Request body size** | Mitigated | Bodies over `AEGIS_MAX_BODY_BYTES` (default 65536) get `413` |
| **SQLite not encrypted** | Low (demo) | Use SQLCipher for production |
| **OpenAI API key in env** | Low | Use secret manager (Vault, AWS SSM) |
| **Audit log is in memory** | Medium | The last 1000 entries are kept and lost on restart; persist them to SQLite for compliance |
| **Log rotation** | Mitigated | Service JSONL logs rotate at 10 MB (3 backups); Docker rotates container logs |

### 🛡️ Security Recommendations

1. **Keep the API key set** — `make start` generates `AEGIS_API_KEY` in `.env`; set it explicitly for direct `docker compose` runs. Enter the key in the control room's Settings view (kept in the tab's session storage and sent as a bearer token), or send the header from scripts
2. **Restrict CORS** — Leave `AEGIS_CORS_ORIGINS` empty, or list only the origins you trust
3. **Set the allowed hosts** — Add the name you reach Aegis by to `AEGIS_ALLOWED_HOSTS`
4. **Protect the audit log** — Restrict access to the SQLite or PostgreSQL database and exported files
5. **Use HTTPS** — Deploy behind a TLS-terminating proxy

## 📊 Data Flow

```
User clicks "Inject Fault"
        ↓
POST /api/chaos
        ↓
Control plane → POST /admin/faults → Checkout/Inventory
        ↓
Fault state updated in memory
        ↓
Prometheus scrapes /metrics every 5s
        ↓
Engine rule fires (checkout error rate > 15%, or SLO burn above its configured threshold, for AEGIS_DETECTION_CYCLES cycles)
        ↓
Incident Engine detects → Creates incident in SQLite
        ↓
Agent Investigator runs on a capped background pool (4 at once)
        ↓
  ┌─ Queries Prometheus (metrics)
  ├─ Reads JSONL logs
  ├─ Reads runbook
  └─ Builds evidence + recommendation
        ↓
Status: recommendation_pending
        ↓
Operator clicks "Approve" in dashboard
        ↓
POST /api/incidents/{id}/approve (with the reviewed recommendation_revision)
        ↓
Operator clicks "Execute fix"
        ↓
POST /api/incidents/{id}/execute (with the approved recommendation_revision)
        ↓
Remediation Executor → POST /admin/faults/clear
        ↓
Fault cleared → Signals return to normal
        ↓
Status: resolved (after 2 healthy cycles)
```

## 🐳 Docker Compose Topology

```
┌─────────────────────────────────────────────────────────────┐
│                Docker Compose default network                │
│                                                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  │
│  │ Control  │  │ Checkout │  │ Inventory│  │Prometheus│  │
│  │ Plane    │──│ Service  │  │ Service  │  │          │  │
│  │ :8000    │  │ :8000    │  │ :8000    │  │ :9090    │  │
│  └──────────┘  └──────────┘  └──────────┘  └──────────┘  │
│       │                                        │          │
│       │            ┌──────────┐  ┌──────────┐  │          │
│       │            │  Grafana │  │  Loki    │  │          │
│       │            │  :3000   │──│  :3100   │  │          │
│       │            └──────────┘  └──────────┘  │          │
│       │                        ┌──────────┐    │          │
│       │                        │ Promtail │────┘          │
│       │                        └──────────┘               │
│       └──────────────────────────────────────────────────┘│
└─────────────────────────────────────────────────────────────┘
```

## 📈 Prometheus Metrics

| Metric | Type | Labels | Description |
|--------|------|--------|-------------|
| `aegis_http_requests_total` | Counter | service, method, route, status | HTTP requests; `route` is the route template, or `unmatched` |
| `aegis_http_request_duration_seconds` | Histogram | service, method, route | Request latency |
| `aegis_dependency_requests_total` | Counter | service, dependency, status | Dependency calls |
| `aegis_dependency_errors_total` | Counter | service, dependency, reason | Dependency errors |
| `aegis_fault_active` | Gauge | service, fault | Active faults |
| `aegis_cpu_burn_active` | Gauge | service | CPU stress active |
| `aegis_simulated_replicas` | Gauge | service | Simulated scale |

## 🔔 Alert Rules

The incident engine evaluates these in-process with the queries in `aegis/queries.py`; they are not Prometheus alerting rules. Separate Prometheus alerts about Aegis itself (engine stalled, notifications dropped, database size, backup age) are in `observability/aegis-alerts.yml`. HTTP rules count only `/api/*` routes, so scrapes and health probes do not dilute them.

| Rule | Condition | Severity |
|------|-----------|----------|
| `checkout_error_rate` | Checkout 5xx share of API requests > 15% (2 m rate) | high |
| `checkout_slo_burn` | Checkout error-budget burn rate > 6x by default (2 m rate, 99.5% SLO; target, window, and threshold configurable) | high |
| `slo_burn_1h` | Error budget burning over 14.4x in both the last 1 h and 5 m | high |
| `slo_burn_6h` | Error budget burning over 6x in both the last 6 h and 30 m | high |
| `slo_burn_3d` | Error budget burning over 1x in both the last 3 d and 6 h | medium |
| `checkout_p95_latency` | Checkout p95 API latency > 0.75 s | medium |
| `inventory_dependency_errors` | Checkout's inventory dependency errors > 0.05/s | high |
| `checkout_cpu_burn` | Synthetic CPU stress active on checkout | medium |
| `checkout_down` | A checkout target fails its Prometheus scrape | high |

A rule must breach for `AEGIS_DETECTION_CYCLES` consecutive cycles before an incident opens. The `slo_burn_*` rules open one on the first breach: their long and short windows already filter blips. They read the error ratios that Prometheus records from `observability/slo-rules.yml`, which `make slo-rules` generates from the catalog's SLO. A window counts only once Prometheus holds 75% of it, so on a fresh demo these rules stay quiet. A signal that stays unreadable for `AEGIS_BLIND_SECONDS` opens one `telemetry:blind` incident.
