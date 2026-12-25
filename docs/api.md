# API reference

## Useful API calls

Every `/api` endpoint, reads included, requires a bearer token or OIDC session whenever `AEGIS_API_KEY` is configured, because incidents, logs and metrics are customer data. The token is the shared `AEGIS_API_KEY` (an admin credential) or a named principal's token; the UI shell, `/healthz`, `/readyz`, `/metrics` and the API docs stay open (`/metrics` can be protected with `AEGIS_METRICS_TOKEN`). The control room asks for the key once and keeps it for the browser tab; the examples below assume the key is exported as in [Run Aegis](getting-started.md#run-aegis). Interactive API docs are served at <http://localhost:8000/docs> (with ReDoc at <http://localhost:8000/redoc>).

### Principals and roles

`AEGIS_API_KEY` is the shared bootstrap **admin** credential. For named operators, create a principal: its bearer token is returned once and stored only as a SHA-256 hash. A request authenticated with a principal token records that principal's name on approvals, executions and resolutions, whatever the request body's `approver` field says, with `actor_verified: true`. With the shared key the body's approver is recorded as typed but marked `actor_verified: false` on the approval, resolution, event and audit entry, because the shared key cannot prove who typed it. A disabled or rotated token stops authenticating immediately.

| Role | Allowed |
|------|---------|
| `auditor` | Read and export incidents (including postmortems) and the audit log only. |
| `viewer` | Read incidents, logs, metrics, catalog, engine status and notification health. |
| `responder` | Viewer plus investigate and resolve incidents, force an engine cycle, and send Alertmanager webhooks. |
| `approver` | Responder plus approve and execute remediations, and read the audit log. |
| `admin` | Everything, including principals, chaos injection and notification settings. |

`GET /api/me` returns the caller's name, role, source (`shared_key`, `token`, `oidc`, or `open` in demo mode) and permission list. The control room uses it to hide actions your role cannot perform, such as Approve or Execute; the permission checks themselves stay on the server, so a hidden button is a convenience, not the guarantee.

```bash
# Who am I, and what may I do?
curl http://localhost:8000/api/me -H "Authorization: Bearer $AEGIS_API_KEY"

# Create a principal (admin key). Copy the token now: it is shown once.
curl -X POST http://localhost:8000/api/principals \
  -H "Authorization: Bearer $AEGIS_API_KEY" -H 'content-type: application/json' \
  -d '{"name":"ada","role":"approver"}'

# List, rotate, disable and enable them (all require the admin key)
curl http://localhost:8000/api/principals
curl -X POST http://localhost:8000/api/principals/2/rotate -H "Authorization: Bearer $AEGIS_API_KEY"
curl -X POST http://localhost:8000/api/principals/2/disable -H "Authorization: Bearer $AEGIS_API_KEY"
curl -X POST http://localhost:8000/api/principals/2/enable -H "Authorization: Bearer $AEGIS_API_KEY"
# Erasure request: drop the client addresses recorded for principal 2 in the audit log (entries stay)
curl -X POST http://localhost:8000/api/principals/2/audit-identity/erase -H "Authorization: Bearer $AEGIS_API_KEY"
```

Principal management needs `AEGIS_API_KEY` set and answers 503 without it, because an unauthenticated demo must not mint credentials. Named principals are also checked only while `AEGIS_API_KEY` is set; unsetting it returns to the open demo mode described above. Treat tokens like any bearer credential: keep them out of URLs and logs.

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
# CSV prefixes formula-like cells with an apostrophe
curl 'http://localhost:8000/api/incidents/export?format=csv'

# Trigger investigation manually
curl -X POST http://localhost:8000/api/incidents/<incident-id>/investigate \
  -H "Authorization: Bearer $AEGIS_API_KEY"

# The UI normally performs these two calls after investigation. Read the recommendation first:
# both calls name the revision you reviewed.
curl http://localhost:8000/api/incidents/<incident-id> \
  -H "Authorization: Bearer $AEGIS_API_KEY" | jq '{recommendation_revision, recommendation: .data.recommendation}'
curl -X POST http://localhost:8000/api/incidents/<incident-id>/approve \
  -H "Authorization: Bearer $AEGIS_API_KEY" \
  -H 'content-type: application/json' \
  -d '{"approver":"demo-operator","recommendation_revision":"<recommendation_revision>"}'
curl -X POST http://localhost:8000/api/incidents/<incident-id>/execute \
  -H "Authorization: Bearer $AEGIS_API_KEY" \
  -H 'content-type: application/json' \
  -d '{"approver":"demo-operator","recommendation_revision":"<approved_revision>"}'
```

`recommendation_revision` identifies the action, target, parameters and destination of a recommendation; its wording and new evidence do not change it. `data.recommendation` is shown as it would run now: `parameters` holds every value that will be sent, defaults included, and `destination` is where it goes, `{"url"}` for a service's admin API or `{"cluster", "namespace", "deployment"}` for Kubernetes, never with credentials. A recommendation that cannot run as configured has no `destination`, and approving it is refused with the reason. The incident detail returns it, and the incident list does for incidents in `recommendation_pending`. `approve` requires it (422 without) and answers HTTP 409 when the stored recommendation is no longer that one: read the incident and review it again. The approve response and the detail also return `approved_revision`, the revision of the approved action. It is null when nothing is approved, or when the approval does not record which version was reviewed (it may come from an earlier release); such an approval never runs, and trying to execute it returns the incident to review. If a later investigation proposes something else before the fix runs, the approval is withdrawn (an `approval_withdrawn` timeline event) and the incident needs a new one.

`execute` always runs the approved action. It requires `recommendation_revision` (422 without) and answers 409 unless that is the `approved_revision`. This is checked before anything else, so a repeat that names another revision is refused instead of being told `already_executed`. It also answers 409, and returns the incident to review, when the destination or a value that would be sent has changed since the approval.

`execute` returns `status` `executed`, `already_executed` (this approval already ran; nothing was called) or `dry_run`, plus the `idempotency_key`, `attempts` and initial `verification` state. It answers HTTP 409 when refused (not approved, already executing, not permitted, target busy), 429 with `Retry-After` over the per-target limit, and 502 when the service did not accept the action.

`GET /readyz` returns HTTP 503 (`status: unavailable`) when the database cannot be queried, the incident-engine thread has stopped, or the engine is stalled (no successful cycle within the heartbeat limit; see [Engine supervision](operations.md#engine-supervision)). `checks.engine` says which (`ok`, `degraded`, `stalled`, `stopped`) and `checks.engine_reason` explains a non-ok state. Prometheus and Loki being down, or the engine failing cycles while its heartbeat is still fresh, only report `status: degraded` with HTTP 200, because Aegis can still serve and record incidents without them. The probe makes no outbound calls: `checks.prometheus` and `checks.loki` are the circuit breakers' last verdict, so a hung backend cannot make the probe time out. Compose uses `/readyz` for the control plane and `/healthz` for the demo services.

Other control-plane routes:
- `POST /api/incidents/{id}/resolve` (requires key): Close an incident by hand with `{"approver": "...", "note": "why"}` (note required, 3 to 500 characters). Allowed from `open`, `investigating`, `recommendation_pending` and `approved`; refused with 409 for `executing` (a remediation owns the incident until it finishes) and for incidents already resolved or closed. It records a `resolved` event, an `incident_resolve` audit entry and `data.resolution`. The Resolve button in the incident detail does the same after a confirmation that asks for the note. If the signal is still firing the incident reopens within `AEGIS_REOPEN_COOLDOWN_SECONDS`.
- `POST /api/v1/alertmanager` (requires a key with the `ingest` permission, held by `responder` and above): Alertmanager webhook receiver; see [Alertmanager](#alertmanager) below.
- `POST /api/incidents/batch/approve` (requires key): Approve the listed incidents and no others: `{"approver": "...", "incidents": [{"id": "...", "recommendation_revision": "..."}]}` with 1 to 500 entries, each incident once. Every entry is checked as if approved on its own. The response has `approved` (ids), `count`, and `skipped` (`id` and `reason`) for entries that changed, are no longer pending, have no automated fix or are refused by the allowlist.
- `POST /api/chaos` (requires key): Inject bounded faults into demo services (`service`, `fault`, `duration_seconds`, `intensity`).
- `GET /api/license`: Whether this installation is on its trial, licensed or past either (`state`, `message`, `ends_at`, `days_left`, `customer`, `plan`, `license_id`); see [Licensing](licensing.md). It never returns the key.
- `GET /api/ai`: Where AI requests go: `kind` (`none`, `this_computer`, `public`, or `custom` for a gateway or another Ollama server), `host` (name only) and a plain `message`. It never returns the key or the full address.
- `GET /api/audit` (requires key): Audit trail entries, newest first, paged and filtered in SQL (`?limit=50&offset=0&action=&incident_id=&approver=`; `total` counts every match).
- `GET /api/audit/export?format=csv&since=2026-01-01&until=2026-01-31` and the audit list both require `audit:read` (auditor, approver or admin). Both dates are optional and inclusive in UTC. The default JSON response contains `entries`, `count` and `exported_at`. Both formats stream newest first and include only ID, time, action, incident ID, approver, principal and actor verification. Known credential patterns are masked. CSV prefixes formula-like cells with an apostrophe. The server records `audit_export` before sending data and returns 503 if it cannot record the request. The download excludes that event and later IDs. Concurrent pruning may remove rows during a download.
- `GET /api/engine/status`: Engine heartbeat (last success, last error, consecutive failures, cycle counts, and `role`: `single`, or `leader`/`standby` when replicas share a PostgreSQL database) and the state of the Prometheus, Loki and LLM circuit breakers.
- `GET /api/notifications/status`: Per-destination delivery counts, paused/active state, last success/failure times, the next scheduled quiet-window change (`pause_next_change`, with the earliest in `next_pause_change`), queue depth and worker state. It never returns endpoint URLs or credentials.
- `GET /api/notifications/history`: The newest delivery outcomes (`?limit=20`, max 100; optional `destination=webhook|slack|pagerduty|opsgenie|teams|email`, `result=delivered|failed|dropped`, and `since`/`until` dates in `YYYY-MM-DD` form) for the Settings log. Payloads and endpoint details are not stored.
- `GET /api/notifications/history/export`: Download the filtered delivery log as CSV using the same `limit`, `destination`, `result`, `since`, and `until` parameters.
- `POST /api/notifications/history/clear` (requires key): Clear the Settings delivery log. The audit trail is not affected.
- `POST /api/notifications/resume-all` (requires key): Resume every configured destination and persist the change.
- `POST /api/notifications/test` (requires key): Queue a synthetic test delivery to configured, unpaused destinations (`{"destination": "all"|"webhook"|"slack"|"pagerduty"|"opsgenie"|"teams"|"email"}`). The generic webhook receives `notification.test`; PagerDuty receives a resolve and Opsgenie a close for an unused test key, never a new alert.
- `POST /api/notifications/{destination}/pause` and `/resume` (require key): Stop or restart new deliveries to one destination at runtime. Already-queued events still drain, and the pause is persisted in SQLite so it survives a restart.
- `POST /api/notifications/{destination}/windows` (requires key): Save `{"windows": "22:00-07:00,12:00-12:30"}` or reset with `{"reset": true}` the daily quiet windows for one destination. An empty list means no scheduled pause; saved hours apply immediately, persist in SQLite, and override `AEGIS_*_PAUSE_WINDOWS` until reset.
- `GET /metrics`: The control plane's own Prometheus metrics (open unless `AEGIS_METRICS_TOKEN` is set, then it needs that bearer token and no other; not part of the OpenAPI schema; Compose Prometheus scrapes it as job `control`): `aegis_engine_cycle_seconds` (histogram), `aegis_engine_cycle_failures_total{reason}`, `aegis_engine_up`, `aegis_engine_consecutive_failures`, `aegis_engine_last_success_age_seconds`, `aegis_incidents_open`, `aegis_database_size_bytes`, `aegis_remediation_executions_total{result}`, `aegis_notification_deliveries_total{destination,result}`, `aegis_backend_errors_total{backend}` and `aegis_breaker_open{backend}`.
- `GET /api/catalog`: What Aegis watches: whether it runs the bundled demo, each catalog service and whether it has an automated fix, and the availability SLO.
- `GET /api/setup/status`: What the Setup page shows: whether the configured Prometheus and Loki answer (a fixed hint naming the setting to check when not; the details stay in the server log), the scrape jobs Prometheus reports (names usable as catalog services, at most 100), whether the catalog is the demo, how many services it has, whether an API key is set, and which notification destinations are configured. It never returns a URL or a credential and contacts only the configured backends.
- `POST /api/setup/catalog`: Body `{"services": [{"name", "error_rate_threshold", "p95_latency_seconds"}]}` (1 to 50 unique names; error rate in (0, 1], default 0.05; p95 in seconds, default 1). Returns `{"catalog", "services"}`, a starter catalog as TOML text. The server writes nothing and fetches nothing.
- `GET /api/metrics`: Current Prometheus snapshot of the catalog's metrics (the demo's checkout and inventory metrics by default), each with the matching signal's title, threshold and direction.
- `GET /api/logs`: Recent structured JSON logs (`?service=checkout|inventory&limit=40`).
- `GET /api/runbooks`: Available incident runbooks from `runbooks/`.

The control plane rate-limits each caller with two separate budgets per window (`AEGIS_RATE_LIMIT_WINDOW`, default 60 seconds): reads (`GET`) allow `AEGIS_RATE_LIMIT_MAX` requests (default 600) and mutations (`POST`) allow `AEGIS_RATE_LIMIT_MUTATION_MAX` (default 30), so a few tabs polling the API cannot block Approve or Execute. A control-room tab polls about 60 requests a minute, so the read default fits roughly ten tabs. A named principal has one budget wherever it connects from, so people sharing an office or proxy address do not use each other's budget. The shared `AEGIS_API_KEY` is one credential for any number of people, so it is limited per client address, as are requests with no token or a wrong one: guessed tokens spend the address budget, and the failed-key lockout stays per address and applies even to a valid token from a locked-out address. `/`, `/static/*`, `/healthz`, `/readyz` and `/metrics` are not counted. The window uses the monotonic clock.

`GET /api/overview` is computed once per poll interval (`AEGIS_POLL_SECONDS`) and shared by every caller, because it queries Prometheus, Loki and each service's admin API besides the database. The shared answer is dropped as soon as anything is written to the database, so an approval or a new incident shows on the next poll; backend and service health can be up to one poll interval old.

### Alertmanager

Point an Alertmanager receiver at Aegis to have Aegis track and notify on alerts you already run, without rewriting them as catalog signals. Create a `responder` principal for it (see [Principals and roles](#principals-and-roles)) and give Alertmanager its token:

```yaml
receivers:
  - name: aegis
    webhook_configs:
      - url: http://aegis-control:8000/api/v1/alertmanager
        send_resolved: true
        http_config:
          authorization:
            credentials: <principal token>
```

Each distinct `alertname` plus `service` label (or `job` when there is no `service`) is one incident with the root cause `alertmanager:<alertname>[:<service>]`. A firing alert opens it or adds evidence to the open one, notifies like any incident, and reopens a recently resolved one within `AEGIS_REOPEN_COOLDOWN_SECONDS`. The `severity` label maps `critical` to critical, `error`/`high` to high, `warning`/`medium` to medium and `info`/`low` to low; anything else is medium. The title is the `summary` annotation, or the alert name. Set `send_resolved: true`; the polling engine never closes these itself, since it does not read their signal. See [Alert instances](#alert-instances). They are not correlated with the catalog's polled signals, and Aegis proposes no automated fix for them: the investigation records findings only and approval is refused (see [Alert investigations](#alert-investigations)). Labels and annotations are untrusted: at most 20 labels (values cut to 200 characters), a 1,000-character description and a 200-character title are kept, and bodies over `AEGIS_MAX_BODY_BYTES` (default 64 KiB) are refused. The response counts what happened (`received`, `opened`, `updated`, `resolved`, `ignored`), and each call is audited as `alertmanager_ingest`.

#### Alert instances

One incident covers every instance of an alert on a service, such as several pods. Each is tracked by its `fingerprint`, or by a digest of all its labels when there is none, and the incident resolves only when every tracked instance has resolved. The state is stored with the incident, so it survives restarts and is shared by replicas.

- Redelivered notifications change nothing and notify nobody.
- A notification whose `startsAt` is earlier than the one recorded for that instance is ignored, except a resolution whose `endsAt` is not: Alertmanager keeps the earliest start when it merges alerts. With equal or missing times the last delivery wins, so a firing alert is never dropped on a tie.
- Firing alerts in one notification are applied before resolved ones, so replacing an instance does not resolve the incident in between.
- A resolution for an instance Aegis never saw firing closes nothing.
- An incident tracks at most 100 instances. Beyond that, or for an incident opened by an earlier release whose evidence history had already filled or that had already reopened, Aegis cannot tell whether everything resolved: it leaves the incident for someone to resolve by hand and says so in the timeline.
- Aegis knows only the alerts it receives. Leave the receiver's `max_alerts` unset, and raise `AEGIS_MAX_BODY_BYTES` if your groups are large: a truncated or refused notification can leave firing instances unknown.

#### Sensitive labels and annotations

Alerts are redacted before anything is stored, so the API, control room, notifications and exports only ever see the redacted text:

- A label is replaced by `[redacted:secret]` when its name ends in `password`, `passwd`, `passphrase`, `pwd`, `token`, `api_key`, `access_key`, `secret_key`, `private_key`, `credential(s)`, `authorization`, `cookie`, `session_id`, `connection_string`, `dsn`, `email` or `<something>_secret`, and by `[redacted:ip]` when it names a client's address (`client_ip`, `remote_addr`, `source_ip`, ...). The same values are removed from the alert's annotations.
- In any label or annotation, recognisable tokens, emails, URL credentials and `password=...` pairs are replaced. Other IP addresses are kept, since they tell targets apart.
- Instances are still told apart by the fingerprint, or a digest of the original labels. An alert name or service that needs redacting carries a short digest of the original in `root_cause_key`.
- At startup, incidents stored by an earlier release are redacted the same way. With several replicas on one database, stop the old ones before upgrading: the cleanup runs when a replica takes the lead, so an alert an old replica stores after that stays as received until the next change of leader. Backups taken before the upgrade, and free space in the database file, may still hold the originals.

This is pattern matching: a secret with no recognisable shape under an ordinary label name is stored as sent. Do not put secrets in alert labels.

#### Alert investigations

Name the affected service in the alert's `service` label (or `job`) exactly as the catalog does; that is what connects an alert to your telemetry. For such an incident Aegis, without an LLM even when one is configured:

- reads that service's own catalog signals (at most 12, and none started after 20 seconds) and reports which breach their threshold;
- reads that service's recent logs and keeps the newest 5 errors or warnings, else the newest 5 lines;
- attaches a runbook named `<service>-<alert-name>.md` or `<alert-name>.md` (the alert name in kebab case), else one the catalog lists for the service;
- cites up to 3 resolved incidents of the same alert, then of other alerts on the same service;
- lists what it could not collect in `unknowns`, and suggests `next_checks`;
- with [Kubernetes diagnostics](kubernetes-diagnostics.md) on, adds the service's pod findings in `kubernetes` (detected incidents get them too).

Labels and annotations select configured things only: none is put into a query, and no URL in an alert is fetched. Evidence text is redacted for credentials, emails and IP addresses and cut to 500 characters. Confidence is `medium` when Aegis's own signals breach and `low` otherwise, never `high`: a root cause is not claimed. An alert that names no catalog service still gets its annotations, labels, any matching runbook and history. `data.investigation` gains `service` and `unknowns`, and evidence items may carry `at`, the time they were observed. Use **Re-investigate** to collect the evidence again.

### Demo services (Checkout & Inventory)

Each demo service also exposes its own application and admin endpoints:

- `GET /healthz` — Service liveness check (no dependencies, always cheap). The control plane returns 503 with `status: unhealthy` and a `reason` only when its incident engine is wedged (see [Engine supervision](operations.md#engine-supervision)); a telemetry outage never does.
- `GET /readyz` — Readiness: `checks.dependency` reports whether the `DEPENDENCY_URL` service answers (`ok`/`unavailable`). A down dependency yields `status: degraded` but still HTTP 200.
- `GET /metrics` — Prometheus metrics scrape target.
- `GET /api/checkout` (Checkout: port 8080) — Process an order and call the inventory dependency.
- `GET /api/inventory` (Inventory: port 8081) — Check inventory availability for the demo SKU.
- `GET /admin/faults` (requires key) — View currently active faults on the service.
- `POST /admin/faults` (requires key) — Direct fault injection (`fault`, `duration_seconds`, `intensity`).
- `POST /admin/faults/clear` (requires key) — Clear active faults (`{"fault": "<fault_name>"}` or empty for all).
- `POST /admin/scale` (requires key) — Set simulated replica gauge (`{"replicas": 1..3}`).
