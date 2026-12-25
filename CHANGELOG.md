# Changelog

All notable changes to Aegis are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.4.0] - 2027-01-01

### Added

- Optional read-only Kubernetes diagnostics: investigations show CrashLoopBackOff, OOMKilled,
  image pull, Evicted, repeatedly exiting and Pending or unschedulable pods of the catalog service's Deployment, and pods it cannot create. Off by
  default, with its own namespaces and Role, separate from remediation. See
  `docs/kubernetes-diagnostics.md`.
- Alertmanager incidents are investigated: the named catalog service's signals and logs, a
  matching runbook, earlier incidents, what stays unknown and what to check next. No LLM is used
  and no fix is proposed. The incident page lists the alert instances still firing and the
  affected service. See `docs/api.md#alert-investigations`.
- Default Kubernetes installs pass the "restricted" Pod Security Standard, and the first Helm
  install needs one Secret. With your own catalog, set `catalog.hasAdminUrl`. Read
  `docs/kubernetes.md` before upgrading.
- Aegis refuses to start on a volume it cannot write to and says why. If storage fails later, the
  engine reports `degraded` instead of `ok`.
- A product page for buyers (`docs/index.html`), plain static files that GitHub Pages can serve from
  `docs/`. The README now says how to ask for a commercial license.
- License keys: `AEGIS_LICENSE_KEY` holds a signed key that is checked offline, and an installation
  without one shows a 30-day trial counted from its first start on this release. Settings and
  `GET /api/license` show the state, and a banner appears near the end and after it. Nothing is
  switched off when a trial or license ends. See `docs/licensing.md`.
- Multiwindow, multi-burn-rate SLO alerts (`slo_burn_1h`, `slo_burn_6h`, `slo_burn_3d`), from
  Prometheus recording rules generated from the catalog's SLO (`make slo-rules`,
  `python -m aegis.slo_main`). They skip `AEGIS_DETECTION_CYCLES`. A custom catalog opts in with
  `service` and `cause` under `[slo]`. Compose Prometheus now keeps 4 days of data, not 2.
- A Setup page in the control room: checks the configured Prometheus and Loki, lists the scrape jobs
  Prometheus reports, generates a starter service catalog from the services and thresholds you pick,
  and sends a test notification (`GET /api/setup/status`, `POST /api/setup/catalog`). Read-only: it
  writes no file and fetches no address a caller supplies. See `docs/onboarding.md`.
- Several control-plane replicas on one PostgreSQL database: they elect a leader through a lease
  row (`AEGIS_LEADER_LEASE_SECONDS`), only the leader runs detection and auto-resolution, and
  `/api/engine/status` reports the replica's `role`. Claiming a fix, opening an incident and merging
  into one are race-safe across replicas, so a fix still runs exactly once.
- AI providers: the tool-calling investigator now talks to a model through a small provider
  interface (`aegis/ai_providers.py`). OpenAI behaves as before; `AEGIS_AI_PROVIDER=ollama`
  (with `AEGIS_OLLAMA_URL`, `AEGIS_OLLAMA_MODEL`) uses a local Ollama server and is never chosen
  implicitly, `none` forces the deterministic investigator. Redaction, tool allowlist, budgets,
  circuit breaker and remediation validation apply to every provider.
- Company AI gateway: `OPENAI_BASE_URL` sends AI requests to an OpenAI-format gateway instead of the
  public OpenAI service, and `AEGIS_OPENAI_CA_FILE` trusts a private certificate authority for those
  requests only. The address is checked at startup (https, or http on this computer), redirects are
  never followed, and the key is removed from error text. Settings, `GET /api/ai` and the startup log
  say where AI requests go. An `OPENAI_BASE_URL` that the OpenAI library already picked up from the
  environment is now held to the same rules, so an http address on another host stops startup.
- PostgreSQL storage beside SQLite, chosen by `AEGIS_DATABASE_URL` (SQLite stays the default),
  with versioned migrations and `python -m aegis.migrate_main` to copy an SQLite database across.
  The `postgres` extra installs the driver; the image includes it.
- Kubernetes remediation: approved recommendations can restart, scale (within
  `AEGIS_KUBERNETES_MIN_REPLICAS`/`MAX_REPLICAS`) or roll back a Deployment through the
  Kubernetes API, as `restart_deployment`, `scale_deployment` and `rollback_deployment`. Off by
  default (`AEGIS_KUBERNETES_ENABLED`), scoped to `AEGIS_KUBERNETES_NAMESPACES`, taken only from the
  catalog's new `[services.kubernetes]` entries and a cause's `action`, and allowed only by
  explicit `service:action` entries in `AEGIS_REMEDIATION_ALLOWED_ACTIONS`; approval, idempotency,
  retries, dry run, rate limits, audit and verification are unchanged. Ships an opt-in Kustomize
  overlay (`deploy/k8s/remediation`) and Helm values (`kubernetesRemediation`) with a namespaced
  Role granting only what the three actions use. See `docs/remediation.md`.

- Datadog and AWS CloudWatch as telemetry sources: a catalog signal can set `source = "datadog"` or
  `"cloudwatch"` (`AEGIS_DATADOG_*`, `AEGIS_CLOUDWATCH_*`; off by default). A failed or empty read is
  missing data, as for Prometheus. See `docs/catalog.md`.
- Opsgenie, Microsoft Teams (Workflows webhook) and email (SMTP) as notification destinations, with
  quiet windows, test sends and delivery history like Slack and PagerDuty (`AEGIS_OPSGENIE_*`,
  `AEGIS_TEAMS_*`, `AEGIS_SMTP_*`, `AEGIS_EMAIL_*`; off by default). See `docs/notifications.md`.

- The control room overview shows a "Prometheus unreachable, check PROMETHEUS_URL" banner, with the
  error, while Prometheus cannot be read.
- `make start` prints the last lines of the control container's log when the control room does not
  respond in time.
- `make start` checks for `python3`, `curl` and Docker Compose before writing `.env` or building,
  names every missing one with how to fix it, and ends with the next steps (where the API key is,
  the Chaos lab, `make down`). Getting started gains a "Run from the wheel" section.

- A Helm chart at `deploy/helm/aegis` for the control plane (Deployment fixed at one replica,
  Service, ConfigMap, data claim, backup CronJob with its own claim, optional Ingress and
  PrometheusRule). It references the existing `aegis-secrets` and `aegis-service-secrets`
  Secrets instead of creating any, and everything optional is off by default. See
  `docs/operations.md`.
- Optional OIDC single sign-on for the control room (`AEGIS_OIDC_ISSUER` and the other
  `AEGIS_OIDC_*` settings; off by default, nothing changes without them). Authorization
  code flow with PKCE and issuer discovery; ID tokens are checked for signature, issuer,
  audience, expiry and nonce; IdP groups map to roles (a user in no mapped group is refused unless `AEGIS_OIDC_DEFAULT_ROLE` is set); the session cookie
  is `HttpOnly`, `Secure`, `SameSite=Lax`, writes need an `X-CSRF-Token`, and approvals
  made through it are recorded with `actor_verified: true`. The token and JWKS endpoints must be on
  the issuer's host unless `AEGIS_OIDC_ALLOW_CROSS_HOST_ENDPOINTS` is set (Google needs it).
  API tokens keep working. Adds the
  `pyjwt[crypto]` dependency. See `docs/sso.md`.

- `POST /api/v1/alertmanager`: an Alertmanager webhook receiver. Firing alerts open or
  refresh one incident per `alertname` and service, resolved alerts close it, and
  notifications work as for polled incidents. It needs the new `ingest` permission (held by
  `responder` and above), caps untrusted label and annotation text, is audited, and the
  incidents are findings-only (no automated fix, never auto-resolved by polling). See
  `docs/api.md`.

- `AEGIS_AUDIT_RETENTION_DAYS` prunes audit entries older than that many days in the
  engine's hourly retention pass (default `0`: keep everything, as before). Admins can
  also `POST /api/principals/{id}/audit-identity/erase` to remove a principal's client
  addresses from the audit log for an erasure request; the entries stay and the erasure is
  itself audited.

- `AEGIS_METRICS_TOKEN` optionally protects `/metrics` with its own bearer token (which
  opens that endpoint only, and `AEGIS_API_KEY` then no longer does). Unset keeps
  `/metrics` open as before.

- Prometheus alert rules for Aegis itself (`observability/aegis-alerts.yml`, loaded by the
  Compose Prometheus, and a `PrometheusRule` in `deploy/k8s/monitoring`): control plane
  down, engine stalled or not ok, notifications dropped, database size, and, on
  Kubernetes, readiness, data volume and backup age. New gauge `aegis_database_size_bytes`.
- `AEGIS_FORWARDED_ALLOW_IPS` names the reverse proxies whose `X-Forwarded-For`
  the control plane believes, so the failed-key lockout, rate limits and audit
  client address see the real client behind an ingress instead of one shared
  proxy address. Unset keeps the previous behaviour (only loopback is trusted).
  The Kubernetes ConfigMap carries a commented example.
- `requirements.lock` pins every runtime dependency and the build backend with
  SHA-256 hashes (`make lock`). The image installs it with
  `pip install --require-hashes` and then installs Aegis itself with
  `--no-deps --no-build-isolation`, so a build downloads nothing unpinned, and
  CI fails when the lock no longer matches `pyproject.toml`.

- The Helm chart gains an optional `ServiceMonitor` (`serviceMonitor.enabled`), an optional
  `NetworkPolicy` (`networkPolicy.enabled`) and a `secrets.existingMetricsSecret` reference that
  sets `AEGIS_METRICS_TOKEN` on the pod and authorizes the scrape. `prometheusRule.job` now
  defaults to the release's Service name instead of `control`. `deploy/k8s/networkpolicy` is the
  matching optional policy for the Kustomize base. Pods no longer mount a ServiceAccount token
  (Helm chart and `deploy/k8s/base`).
- A `helm chart` CI job that runs `helm lint --strict` and `helm template` with every optional
  piece on, and `tests/test_helm_chart.py` with `AEGIS_REQUIRE_HELM` so a missing `helm` fails
  instead of skipping.
- A `browser smoke` CI job that installs Playwright's own Chromium and runs
  `tests/test_browser_smoke.py`; a runner without a browser now fails that job
  instead of letting the smoke test skip.
- `docs/onboarding.md`: the rollout order for adopting Aegis on your own
  services (dry run first, a small catalog, one principal per person, a written
  approval policy, notifications, turning fixes on) plus a handover checklist.
- A `backup` CronJob and `aegis-backups` claim in the Kubernetes base. Every night it runs
  `python -m aegis.backup_main` into a claim separate from the data volume (the
  entrypoint's own default, `backups/` beside the database, would share it) and prunes
  copies older than `BACKUP_RETENTION_DAYS` (14). The production overlay sizes the claim
  at 10 Gi. `docs/operations.md` gains a restore procedure, and `tests/test_backup_restore.py`
  backs a database up, restores it over a crashed copy with a stale WAL and reads the rows
  and principals back.

### Security


- Everything sent to the LLM investigator (the incident summary and every tool result) is
  scrubbed first: email addresses, IP addresses, bearer and `Authorization` credentials, JWTs,
  common API key formats, `password=`/`token=`-style values and long hex strings are replaced
  with `[redacted:<kind>]`. Stored evidence is unchanged.
- `SECURITY.md` lists 2.x as the supported release line; it still named 1.x.
- **Breaking:** the control plane no longer sends `AEGIS_API_KEY` to services'
  admin APIs. It sends the new `AEGIS_SERVICE_KEY`, the demo services accept only
  that key, and Aegis refuses to start when the two keys are equal. A compromised
  service used to hold a credential that was admin on the control plane.
  **Upgrading:** generate a second key and set `AEGIS_SERVICE_KEY` on the control
  plane and on every service with an `admin_url`; remove `AEGIS_API_KEY` from the
  services. Compose passes it to all three containers (`make start` generates it).
  In Kubernetes create the `aegis-service-secrets` Secret holding
  `AEGIS_SERVICE_KEY`: the control plane imports it next to `aegis-secrets`, and
  the demo services import only it. Until it is set, Execute and fault injection
  are refused with a message naming `AEGIS_SERVICE_KEY`.
- Approvals, resolutions, their events and every audit entry that names an approver
  carry `actor_verified`: `true` when a principal's token proved the name, `false`
  when the shared `AEGIS_API_KEY` (or the open demo) recorded a typed name. The
  shared key could previously record any name, including a real principal's, with
  nothing to tell it apart from a token-backed approval.
- **Breaking:** the control plane refuses to start on a non-loopback `AEGIS_HOST` (the
  default is `0.0.0.0`) while `AEGIS_API_KEY` is unset. It used to start with every
  `/api` route open and only log a warning, so a bare `docker compose up` or an image
  run without a Secret exposed incident data and Approve/Execute to the network.
  **Upgrading:** set `AEGIS_API_KEY` (`make start` generates one; the Kubernetes
  `aegis-secrets` Secret already carries it), bind `AEGIS_HOST=127.0.0.1`, or set
  `AEGIS_ALLOW_UNAUTHENTICATED=1` to keep an open demo on purpose. Compose passes the new
  variable through; the e2e and Kubernetes smoke runs already set a key.

### Changed

- **Breaking for API clients:** `POST /api/incidents/{id}/approve` and
  `POST /api/incidents/{id}/execute` require `recommendation_revision`, and `POST /api/incidents/batch/approve` requires `incidents`, a list of 1 to 500
  `{"id", "recommendation_revision"}` entries; without them both answer 422. Read the revision from
  the incident detail, or from the list for incidents waiting for approval. The batch response gained
  `skipped` with a reason per entry. The approve response and the incident detail also return
  `approved_revision`, which is the one to execute; any other is refused with 409, also after the fix
  ran.
- **Breaking when upgrading:** an approval that does not record which version was reviewed returns to
  review with an `approval_withdrawn` event, so approve it again. Stop every old control plane before
  starting this version; see "Upgrading and rolling back" in `docs/operations.md`.
- What is approved now includes the destination (the service address, or the cluster, namespace and
  deployment, never credentials) and every value that will be sent, defaults included. The control
  room shows both in all its approval and execution dialogs, and the postmortem lists the destination.
  A change to either after the approval needs a new review. An `admin_url` or
  `AEGIS_KUBERNETES_API_URL` with a query or fragment can no longer be used for a fix.
- The audit log has one `approve` entry per approved incident with its `recommendation_revision`, for
  single and batch approvals.
- Incident memory also finds finished incidents with another root cause when their text is related
  (BM25), after those with the same root cause. `similar_incidents` entries gained `signal`.
- Anomaly scores use the median and MAD instead of the mean and standard deviation, so an outage in
  the recent history no longer hides the next anomaly. Catalog signals take an optional `season`
  (`day` or `week`) to be scored against the same time in past seasons.

- The engine reads a cycle's signals in parallel (at most 8 at a time, evaluated in catalog
  order so results are unchanged) and runs investigations on a pool of 4 threads instead of
  one thread per incident. Queued investigations are dropped at shutdown and resume on the
  next start.

- The release workflow is split into `verify`, `image` and `release` jobs with
  per-job token scopes (nothing by default). The changelog section is required before
  the image is built, the image is scanned with Trivy before any registry login, and the
  published image carries an SBOM and SLSA provenance. Actions with a known commit are
  pinned to it; four are still on version tags and the workflow says so.
- Audit entries for `principal_create`, `principal_rotate`, `principal_disable`
  and `principal_enable` also name the affected principal and its role, and the
  audit log's action filter offers all four.
- `/healthz` on the control plane returns 503 when the incident engine is wedged (its
  loop died, or no cycle finished within `AEGIS_ENGINE_STALE_INTERVALS` x the longer of
  the poll interval and the backoff cap, plus the cycle timeout), so the Kubernetes
  liveness probe restarts a stuck process. Failing cycles from a Prometheus or Loki
  outage do not count: they degrade readiness only.
- Rate limits are keyed on the authenticated principal instead of the client address, so
  people behind one NAT or proxy address, and one person with several tabs, no longer
  share a budget. The shared `AEGIS_API_KEY`, requests with no token and requests with a
  wrong token stay per address, so guessed tokens cannot get a fresh budget each and the
  failed-key lockout is unchanged. The default read budget `AEGIS_RATE_LIMIT_MAX` rises
  from 100 to 600 per window: each control-room tab polls about 60 requests a minute, so
  two tabs used to exceed 100. Mutations stay at 30. Set `AEGIS_RATE_LIMIT_MAX=100` to
  keep the old figure.

### Fixed

- Secrets, emails and client addresses in alert labels and annotations are redacted before they
  are stored. Incidents from earlier releases are redacted at startup; older backups are not.
- An Alertmanager incident no longer resolves while other instances of the alert (other pods or
  targets) are still firing. Instances are tracked per incident, and redelivered or out-of-order
  notifications are handled. See `docs/api.md#alert-instances`.
- The incident CSV export prefixes formula-like cells (such as an alert summary starting `=`) with an apostrophe.
- An approval covers only the recommendation that was reviewed. When an investigation changed the
  action, target or parameters in between, approving answers 409 and the control room asks for a
  fresh review; it used to record the new action under the reviewer's name.
- The Execute dialog shows the action that will run. It used to show the latest recommendation, while
  the approved one ran. An investigation that proposes something else now withdraws an approval that
  has not run (`approval_withdrawn` in the timeline), and the new action needs its own approval.
- A fix that was withdrawn or taken over during a failover is not sent any more. Checking the approval,
  reserving the execution and moving the incident to `executing` are one database step with an owner,
  the owner is checked before every attempt, and recovery takes over only a stale reservation. The
  leader looks for those before every cycle, so a crash can no longer leave an incident `executing`.
- An attempt whose outcome is unknown is checked against its signal before a newly approved fix for the
  same incident is sent, not only before a repeat of the same approval.
- Two connections to one SQLite database can no longer overwrite each other's change to an incident.
- Batch approval covers only the incidents listed in its dialog. It used to approve everything pending
  on the server, including incidents that arrived after the list was loaded.
- The control room gives up on a read that gets no answer within 15 seconds and tries again. One
  stalled request used to block every later refresh, including after switching views.
- `AEGIS_SLO_WINDOW` changed only the label of the SLO card; it now changes the queried window too.
- A Prometheus outage is logged once ("Prometheus unreachable, check PROMETHEUS_URL (...)") with a
  line when it recovers, instead of a warning per query and per rule every cycle.
- A crashed investigation's timeline entry shows the error class (and Aegis's own messages)
  instead of the raw exception text, which for library errors could carry URLs and credentials.
- Batch approval skips incidents that have no automated fix (the service is not answering
  scrapes, or the incident came from Alertmanager), as approving one by one already refused them.
- `/metrics` no longer answers 400 to a Prometheus that scrapes the pod by IP: it skips the
  Host-header allowlist (and only that; `AEGIS_METRICS_TOKEN` still applies) while every
  other route stays checked.
- Notification delivery runs one queue and worker per destination. A hung webhook no
  longer delays Slack or PagerDuty, and a full queue drops only its own destination's
  events (it used to drop the rest of that event's destinations too). `GET
  /api/notifications/status` reports `queue_depth` per destination.
- The control plane no longer looks up a named principal's token on the event loop.
  The lookup takes the store lock, so one slow or busy database call used to hold
  up every request, `/healthz` included. It now runs in the thread pool.
- `docs/operations.md` pointed at `deploy/k8s/configmap.yaml` and `deploy/k8s/ingress.yaml`;
  both live under `deploy/k8s/base/`. A test now checks that every manifest path in the
  guide exists.
- `/readyz` no longer queries Prometheus and Loki: with both hanging it took about
  10.8 s against the probe's 5 s timeout. It reports the engine heartbeat and the
  circuit breakers' last verdict, with no outbound calls (about 20 ms with the same
  hung backends).
- The dashboard overview no longer parses every incident's JSON under the global store
  lock. `investigated_count` read the whole `data_json` column (165 ms at 20,000
  incidents on the benchmark database; `/api/overview` about 260 ms) and
  `find_active_by_root`, which the engine runs per signal, was a full table scan (17 ms).
  Migration 8 adds an index on `(root_cause_key, last_seen)` and a partial index over
  investigated incidents that SQLite maintains on every write; both lookups now take
  about 0.3 ms. The overview itself is cached for one poll interval and dropped on any
  write to the database (about 3 ms for a cached poll). The migration builds the indexes
  at first start, which takes a moment on a large database.

### Removed

- Dependabot configuration. Dependencies are now updated by hand.

## [2.3.0] - 2026-12-08

### Added

- Named principals with hashed bearer tokens and four roles (`viewer`,
  `responder`, `approver` and `admin`). A request authenticated with a principal
  token records that principal on approvals, executions, resolutions and audit
  entries; the shared `AEGIS_API_KEY` remains the bootstrap admin credential.
- `GET/POST /api/principals` plus `disable`, `enable` and `rotate` actions, so
  tokens can be issued and revoked without restarting Aegis.
- `GET /api/me`, which returns the caller's principal, role and permissions.
- The control room hides actions the current role cannot perform (approve,
  execute, investigate, resolve, principals, engine cycles, chaos, notification
  settings) and names the role that is missing instead of showing a button that
  would be refused.
- The audit log tells a role without `audit:read` why the trail is hidden instead
  of showing a refused request, and no longer asks the API for it.
- `docs/operations.md` documents running principals in production: one per
  operator, which role to grant, rotation, revocation and backups.
- `docs/releasing.md`, the checklist used to cut and verify a release.

### Security

- Principal tokens are stored only as SHA-256 hashes and are returned once,
  when created or rotated.

### Upgrade notes

- The database gains migration 7 (the `principals` table); an existing volume
  upgrades in place on startup. Nothing changes until you create a principal:
  the shared `AEGIS_API_KEY` keeps authenticating as an admin.
- Roles are enforced only while `AEGIS_API_KEY` is set. Leaving it unset keeps
  the open demo behaviour, with principal management refused (503).

## [2.2.1] - 2026-12-08

### Fixed

- Published images are labelled `org.opencontainers.image.licenses=BUSL-1.1`.
  The 2.2.0 image carries `NOASSERTION`, because the release workflow took the
  label from GitHub's license detection; its bundled `LICENSE` file is correct.

## [2.2.0] - 2026-11-30

The first release under the Business Source License 1.1.

### Changed

- **License:** future versions are source-available under the Business Source
  License 1.1. They are free for evaluation and non-production use; production
  use needs a commercial license, and each version becomes Apache 2.0 four
  years after it is published. Versions 2.1.0 and earlier remain MIT.

## [2.1.0] - 2026-11-30

The control room follows your service catalog, and the README is a landing
page with the reference material in `docs/`.

### Added

- `GET /api/catalog`: the services, SLO and mode (demo or catalog) the control
  room adapts to.
- Metric snapshots carry the matching signal's title, threshold and direction.
- Documentation in `docs/`: getting started, service catalog, configuration,
  API, operations, remediation and notifications.

### Changed

- The control room follows the catalog. It lists the catalog's services, and a
  service without an admin API shows its liveness signal (or "unknown"). The
  SLO card names the catalog's SLO, metric cards show each signal's title and
  threshold, and breaching values are coloured like their bars. Chaos lab
  appears only in demo mode, and the wording no longer assumes the demo.
- The default approver name is `operator` instead of `demo-operator`.
- The README is a short landing page with screenshots; reference material
  moved to `docs/` unchanged.

## [2.0.0] - 2026-11-30

Aegis now watches your own services, not only the bundled demo, and locks down
its API reads. The API change is breaking: see Changed.

### Added

- Credentials for Prometheus and Loki: a bearer token or a username and
  password for each, and `LOKI_TENANT_ID` (sent as `X-Scope-OrgID`) for a
  multi-tenant Loki. Each backend receives only its own credentials, and they
  are validated at startup.
- Python 3.14 and 3.15 in the test matrix; the container image runs 3.15.

### Fixed

- `docker compose up` never started the control plane, Promtail or Grafana:
  the `grafana/loki` 3.7 image is distroless, so its `wget` health check
  always failed. Loki now has no health check and its dependents wait for it
  to start; `/readyz` still reports it.
- A service catalog (`AEGIS_CATALOG_PATH`, TOML) so Aegis can watch any
  services, not only the bundled demo. Signals, liveness checks, dependency
  correlation, runbooks, fixes, the metric panel and the SLO all come from it,
  and it is validated at startup. See `examples/payments-catalog.toml`.
- Catalog services can read their logs from Loki: set `logs` to a LogQL stream
  selector and investigations and the Telemetry view cite those lines.
- A staging ServiceMonitor overlay so the staging Services are scraped by the
  same Prometheus instance.
- A weekly health report issue covering workflow failures, open nightly smoke
  issues and the latest release.
- A `Protect release tags` ruleset that makes published `v*` tags immutable.

### Changed

- Development status is now Beta: the product is ready for pilots.
- Secrets (the API key, webhook and notification credentials, backend
  credentials) are left out of the settings object's `repr`.
- **Breaking:** with `AEGIS_API_KEY` set, every `/api` read (incidents,
  exports, postmortems, logs, metrics, runbooks, overview, engine and
  notification status) now needs the key too. The control room sends it on
  every request and downloads protected files with it; a key the server
  rejects is dropped from the tab so polling cannot trip the lockout.
- Detection, correlation, investigation, remediation and the control room read
  the service catalog. With no catalog configured the demo keeps its rules,
  correlation, runbooks and fixes; an incident whose root cause is not in the
  catalog now gets a low-confidence advisory investigation with no fix, and the
  LLM prompt names the catalog's fixable services.
- A recommendation's `target` is any well-formed service name; the executor
  checks it against the catalog before acting.
- The control room's service count reflects the catalog instead of a fixed 2.
- The Kubernetes smoke test now applies the base, staging and production
  manifests in a matrix and also runs nightly.
- A failed nightly smoke run opens (or comments on) a labeled GitHub issue, so
  a broken manifest cannot go unnoticed.

## [1.0.1] - 2026-11-29

Patch release that makes the Kubernetes manifests runner-ready, adds a
production overlay and proves the manifests in CI.

### Added

- Production overlay template with 90-day retention, real remediation, a
  2 GiB claim and larger control-plane allocations.
- A kind-based smoke test that builds the image from the checkout, applies
  `deploy/k8s/base`, waits for every Deployment and checks the API through the
  control Service on every push and pull request.

### Fixed

- Demo services in Kubernetes now set `LOG_PATH` to the mounted log directory;
  the previous default tried to create `./logs` on a read-only root filesystem.
- The control-plane claim is chowned to uid 10001 by a minimal init container,
  because hostPath-based provisioners do not apply `fsGroup`.
- Probes now run inside the container: kubelet HTTP probes run from the node,
  so loopback missed the pod and the default pod IP was rejected as an unknown
  `Host` header.

### Changed

- Release workflow container actions moved to their Node 24 majors:
  `docker/login-action@v4`, `docker/metadata-action@v6`,
  `docker/setup-buildx-action@v4` and `docker/setup-qemu-action@v4`.

## [1.0.0] - 2026-11-29

First tagged release. Aegis is a local, evidence-first AI SRE copilot for a
checkout-and-inventory environment: it detects abnormal signals, correlates
them into incidents, investigates with real telemetry and runbooks, and
proposes a bounded remediation that a human must approve.

### Added

- Checkout and inventory demo services with Prometheus metrics, structured
  JSONL logs, bounded fault injection (latency, errors, dependency failure,
  CPU stress) and simulated replica scaling.
- Docker Compose stack with Prometheus, Grafana, Loki and Promtail, bound to
  loopback by default.
- Threshold rules plus a rolling z-score anomaly detector, a configurable
  checkout availability SLO, and fast error-budget burn-rate alerts.
- Signal correlation into one incident per root cause, including rewriting
  checkout symptoms to an inventory dependency when that is the common cause.
- Evidence-citing investigator with five read-only tools (current metrics,
  recent logs, runbooks, incident timeline, and similar past incidents), with
  an optional OpenAI tool-calling path and a deterministic local fallback.
- Human approval gate, idempotent execution, per-target allowlists, rate
  limiting, retries, post-action verification and escalation.
- Markdown postmortem for every resolved incident.
- Signed webhook notifications plus Slack and PagerDuty adapters, a bounded
  delivery queue, per-destination pause/resume, quiet windows and a delivery
  log with CSV export.
- Web control room for incidents, evidence, timelines, metrics and the
  approval gate, with a settings view for notifications and engine health.
- SQLite incident history with versioned migrations, retention pruning,
  online backups, audit log, paging, filtering and CSV/JSON export.
- Published package with `aegis-control`, `aegis-service` and `aegis-backup`
  console scripts, and a multi-arch container image.
- Kustomize deployment for Kubernetes: hardened control-plane and demo-service
  Deployments, a persistent claim for SQLite, and a TLS ingress, with the image
  tag kept in step with the package version.
- Optional ServiceMonitor for kube-prometheus-stack and a staging overlay with
  its own namespace, host, retention, claim size and dry-run remediation.

### Security

- Bearer-key protection for every state-changing route, failed-key lockout,
  request-size limits, strict security headers, Host-header validation,
  same-origin CORS by default and startup validation of every setting.
- Container image runs as an unprivileged user with a read-only root
  filesystem, all Linux capabilities dropped and `no-new-privileges`; the
  Kubernetes Deployments repeat the same restrictions.
- Dependabot keeps Python, image, Compose and action dependencies current, and
  CodeQL analyzes every push and pull request plus a weekly schedule.
- Untrusted telemetry is confined to a narrow read-only tool surface for the
  LLM investigator; remediation cannot run shell commands or arbitrary URLs.

### Operations

- Engine supervision with cycle timeouts, exponential backoff, a heartbeat and
  readiness states, plus graceful shutdown and startup recovery for
  interrupted investigations and executions.
- Circuit breakers for Prometheus, Loki and the LLM, with bounded retries and
  explicit degradation instead of false resolution.
- Fault-injection end-to-end proof (`make e2e-reliability`) covering outages,
  restarts and a kill under load.

### Documentation

- README, architecture and API reference, runbooks, a webhook receiver demo,
  and this changelog.

[Unreleased]: https://github.com/underratedgitter/Aegis/compare/v2.4.0...HEAD
[2.4.0]: https://github.com/underratedgitter/Aegis/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/underratedgitter/Aegis/compare/v2.2.1...v2.3.0
[2.2.1]: https://github.com/underratedgitter/Aegis/compare/v2.2.0...v2.2.1
[2.2.0]: https://github.com/underratedgitter/Aegis/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/underratedgitter/Aegis/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/underratedgitter/Aegis/compare/v1.0.1...v2.0.0
[1.0.1]: https://github.com/underratedgitter/Aegis/releases/tag/v1.0.1
[1.0.0]: https://github.com/underratedgitter/Aegis/releases/tag/v1.0.0
