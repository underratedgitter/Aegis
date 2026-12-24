# Operations and deployment

## Operations

### Containers

- The image runs as the unprivileged user `aegis` (uid 10001), installs runtime dependencies only, and has a built-in `HEALTHCHECK` on `/healthz`.
- Compose runs the Aegis containers with a read-only root filesystem (`/tmp` is a tmpfs), all Linux capabilities dropped, `no-new-privileges`, an init process, rotated container logs (10 MB x 3), and `restart: unless-stopped`. Every Aegis module logs JSON (INFO and above, with exception text and the process's service name); the demo services also write `LOG_PATH` as JSONL, rotated at 10 MB with 3 backups. Promtail keeps its read positions on the `promtail-data` volume, so recreating the container does not re-ship old logs to Loki. Checkout waits for a healthy inventory; the control plane waits for healthy checkout, inventory and Prometheus, and for Loki to start (the Loki image is distroless and has no health check; `/readyz` reports it).
- Compose passes `AEGIS_ALLOW_UNAUTHENTICATED` (default `false`: the control plane will not start on `0.0.0.0` without `AEGIS_API_KEY`) to the control plane, and `AEGIS_CORS_ORIGINS`, `AEGIS_ALLOWED_HOSTS`, `AEGIS_AUTH_FAIL_MAX`, `AEGIS_AUTH_FAIL_WINDOW` and `AEGIS_MAX_BODY_BYTES` to all three Aegis containers and `AEGIS_SIGNAL_EVENT_INTERVAL`, `AEGIS_RETENTION_DAYS`, `AEGIS_DETECTION_CYCLES`, `AEGIS_BLIND_SECONDS`, `AEGIS_REOPEN_COOLDOWN_SECONDS`, `AEGIS_CYCLE_TIMEOUT_SECONDS`, `AEGIS_ENGINE_STALE_INTERVALS`, `AEGIS_ENGINE_MAX_BACKOFF_SECONDS` and `AEGIS_SHUTDOWN_GRACE_SECONDS` plus the `AEGIS_REMEDIATION_*` settings to the control plane, as well as `AEGIS_MAX_EVIDENCE`, `AEGIS_RATE_LIMIT_MAX`, `AEGIS_RATE_LIMIT_MUTATION_MAX` and `AEGIS_RATE_LIMIT_WINDOW`, each with the default from `aegis/settings.py`; set them in the shell or `.env`. `tests/test_compose_env.py` derives the expected list from the `Settings` fields, so a new setting without a passthrough fails the suite.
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

Liveness is stricter about what it blames. `/healthz` returns 503 (and the Kubernetes liveness probe restarts the pod) only when the engine is wedged: its loop thread died, no cycle finished, success or failure, within `AEGIS_ENGINE_STALE_INTERVALS` x max(`AEGIS_POLL_SECONDS`, `AEGIS_ENGINE_MAX_BACKOFF_SECONDS`) plus one cycle timeout (default 3 x 60 s + 60 s = 240 s), or an abandoned cycle has stayed alive past that limit. A Prometheus or Loki outage fails or times out cycles but never wedges the loop, so it degrades readiness and does not restart anything. `/readyz` makes no outbound calls: it reports the engine heartbeat and the Prometheus and Loki circuit breakers. Loki's breaker moves when Loki is used (log reads and the overview), so `checks.loki` reflects the last use, not a probe made at that moment.

### Fault-injection proof

`make e2e-reliability` (`scripts/e2e_reliability.sh`) builds a separate Compose project (default `aegis-rel`, host ports `E2E_PORT_BASE` to +5, default 8140-8145, never the default project) and injects real faults: a latency fault walked through investigation, approval, a double execute, verification and auto-resolve; a dependency fault; Prometheus down mid-incident; Loki down; control restarted mid-execution and mid-verification; checkout stopped; control killed with SIGKILL under load. It exits non-zero if any check fails and removes the project afterwards (`E2E_KEEP=1` keeps it). It needs Docker Compose v2.24+, `curl` and `jq`, and takes about 25 minutes.

### Database and backups

Incident history lives in SQLite at `AEGIS_DB_PATH` (Compose: the `aegis-data` volume at `/data`). It runs in WAL mode with `synchronous=NORMAL` and a 10 s busy timeout, so reads do not block the engine and brief lock contention is retried instead of failing.

The schema is versioned with `PRAGMA user_version`. On startup the control plane applies any missing migrations from `MIGRATIONS` in `aegis/storage.py`, each in its own transaction, so a database written by an older release upgrades in place and a failed migration leaves it untouched. A database whose version is newer than the running build is refused rather than opened. Take a `make backup` before upgrading a production volume.

**Upgrading and rolling back.** Stop every old control plane before you start the new one, on PostgreSQL too: do not roll replicas one at a time. An old build refuses to *start* on a newer schema, but one that is already running keeps working, and it does not check the reviewed version, the destination or who owns an execution. If an old replica did overlap, stop it and check each fix it ran in the audit log.

1. Let running fixes finish (no incident in `executing`), stop every replica, and back up: `make backup`, or `pg_dump` for PostgreSQL.
2. Start the new version. Approvals that do not record which version was reviewed return to `recommendation_pending`; review and approve them again. A fix whose outcome was unknown is checked against its signal before anything is sent again.
3. To roll back, stop every new replica, restore the backup from step 1 and start the old version. It cannot open the upgraded database, so what happened since the backup is lost, including which fixes ran: compare each incident the restored database shows as `approved` with the service itself before executing it, or let it be investigated and approved again.

**Retention.** Resolved and closed incidents, together with their timeline events and remediation executions, are deleted once they finished more than `AEGIS_RETENTION_DAYS` days ago (default 30; `0` keeps everything). The engine prunes at most once an hour, in one transaction, and a failed prune is logged and retried without failing the cycle. Active incidents are never pruned, and neither is the audit log unless you opt in (below). **Audit retention and personal data.** The audit log is the record of who approved and executed what, so it is kept by default. `AEGIS_AUDIT_RETENTION_DAYS` (default `0`, keep everything) prunes audit entries older than that many days, on the same hourly schedule; choose it to match your retention policy. Each entry stores the client address the caller connected from (`client_ip`), which is personal data under GDPR-style regimes, and the principal's name. To answer an erasure request for a person, an admin calls `POST /api/principals/{id}/audit-identity/erase`: it sets `client_ip` to NULL on every audit entry whose `principal` or `approver` is that principal (names match case-insensitively), keeps the entries themselves, and records the erasure as a `principal_audit_identity_erase` entry with the number of rows changed. It does not remove the principal's name from the log or from incident timelines, and it does not touch backups: restore from a backup taken before the erasure and the addresses return, so rerun it after a restore and expire old backups (`BACKUP_RETENTION_DAYS`). `aegis_remediation_executions_total` is computed from the stored events, so it drops when old incidents are pruned; Prometheus reads that as a counter reset. `GET /api/incidents/{id}` returns the latest 100 events plus `events_total` (`?events_limit=` up to 1000, and `?events_before=<event id>` for the page before).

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

### PostgreSQL

SQLite is the default. Set `AEGIS_DATABASE_URL` (for example `postgresql://aegis:<password>@db:5432/aegis`) and the control plane stores incidents, events, executions, the audit trail, notification state and principals there instead; `AEGIS_DB_PATH` is then unused. The URL carries the password, so keep it out of the repository: on Kubernetes put it in the `aegis-secrets` Secret, and the settings never print it. The image includes the driver; from a wheel install `aegis[postgres]`.

The schema is versioned in an `aegis_schema` table and migrated on startup under an advisory lock, so several starting processes cannot race. The database must exist, and its user needs to create tables in its schema. A dropped connection is reopened on the next call. `/readyz` reports the database as unavailable while it cannot be queried.

To move an existing SQLite history across, stop the control plane, point `AEGIS_DATABASE_URL` at an empty database and run:

```bash
python -m aegis.migrate_main [/data/aegis.db]
```

The source is opened read-only and must come from this release (start the control plane on it once if it is older). Everything is copied in one transaction with ids kept, and the command exits 1 and leaves PostgreSQL empty if anything fails or the target already holds rows. Then start the control plane with `AEGIS_DATABASE_URL` set.

`make backup` and the Kubernetes backup CronJob only cover SQLite, and `python -m aegis.backup_main` refuses to run while `AEGIS_DATABASE_URL` is set. Back PostgreSQL up with `pg_dump` (or your provider's snapshots) and restore into an empty database.

### Several replicas

With `AEGIS_DATABASE_URL` set you can run more than one control-plane replica on the same database (SQLite is one process: keep it at one replica). The replicas elect a leader, and only the leader runs the engine: detection, auto-resolution, investigations that were interrupted by a restart, and pruning. The others stay on standby, serve the API and the control room from the shared database, and take over when the leader stops.

- **Election.** The leader holds a lease row in the database (`leader_lease`) and renews it every third of `AEGIS_LEADER_LEASE_SECONDS` (default 30), also while a long cycle runs. A leader that cannot reach the database stands down at once. A stopped replica releases the lease so a standby takes over on its next poll; a crashed or partitioned one is replaced when its lease lapses, so detection can pause for up to the lease plus one poll. A deposed leader does not cancel the cycle it is running: it can overlap the new leader for up to one cycle (`AEGIS_CYCLE_TIMEOUT_SECONDS`), and an investigation it already started can finish beside one the new leader resumes. A standby that cannot reach the database reports as failing, not healthy. Lease times come from each replica's clock, so keep them in sync (NTP) to well within the lease.
- **Fixes run once.** Whichever replica receives the Execute call reserves the execution in the database in one step, under its own owner id and only while that exact approval still stands, and the unique idempotency key and one-in-flight-per-target index let exactly one reservation win. The replica checks that it still owns the reservation before every attempt to send, so a fix that was taken over or withdrawn meanwhile is not sent. The others are told the fix already exists or the target is busy, the same answers a single process gives. A starting replica does not run the crash recovery a single process runs at startup, because it cannot tell its own leftovers from a fix another replica is running now. The leader instead looks before every cycle for fixes older than any can last (the longer of 300 s and ten remediation timeouts) and takes over only those same reservations, so a crashed replica's fix returns to `approved` for an operator to retry, as after a single-process crash, whichever replica crashed. A new leader also resumes verifications older than that plus the verification window. Opening an incident and merging into one are serialised across replicas by a database lock, so two replicas cannot open the same incident twice or overwrite each other's evidence.
- **What a standby shows.** `/api/engine/status` reports `role` as `single`, `leader` or `standby`. Incidents, events and the audit log come from the database and match on every replica. The live signal states and the catalog services' scrape liveness are the leader's in-memory view, so a standby shows "no scrape data yet" for them. Detection counters (consecutive breaches) restart when leadership moves, so a new leader needs its `AEGIS_DETECTION_CYCLES` again before it opens an incident. Notification queues are per replica, and `POST /api/engine/run-once` runs a cycle on the replica that receives it, leader or not (it is a manual action, and the database locks above keep it safe).
- **Not covered.** The Kubernetes manifests and the Helm chart still deploy one replica on SQLite; scaling them out needs `AEGIS_DATABASE_URL` in the `aegis-secrets` Secret and a PostgreSQL you run. The in-process overview cache, rate limits and failed-key lockout are per replica.

### Backups and restore on Kubernetes

`deploy/k8s/base/backup.yaml` adds a `backup` CronJob and an `aegis-backups` claim, separate from the `aegis-data` claim: a copy kept on the volume it protects is lost with it. Every night at 02:17 UTC the job runs `python -m aegis.backup_main /backups/aegis-<UTC timestamp>.db` (SQLite's online backup API, integrity-checked, safe while the control plane writes) and then deletes `aegis-*.db` files older than `BACKUP_RETENTION_DAYS` (default 14). The job passes the destination explicitly because the entrypoint's own default, `backups/` next to the database, would sit on the data claim. Edit the schedule and `BACKUP_RETENTION_DAYS` in the CronJob; the claim is 2 GiB (10 GiB in the production overlay), so size it for the retention you keep. The job is scheduled onto the control plane's node, because the data claim is `ReadWriteOnce` and WAL readers need the same host, and `concurrencyPolicy: Forbid` stops runs stacking up. Backups carry principals' token hashes, so protect the claim like a credential store.

```bash
kubectl -n aegis create job --from=cronjob/backup backup-now   # take one immediately
kubectl -n aegis logs job/backup-now                           # prints the file it wrote
```

Check that backups are arriving (a failed job stays visible for three runs: `kubectl -n aegis get jobs`), and rehearse the restore below on a scratch namespace before you need it.

#### Restore on Kubernetes

Stop the control plane first, so nothing holds the database open, then restore from a throwaway pod that mounts both claims:

```bash
kubectl -n aegis scale deploy/control --replicas=0
kubectl -n aegis wait --for=delete pod -l app.kubernetes.io/component=control --timeout=120s

# Helper pod with both claims (use the image tag you run).
kubectl -n aegis apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata: {name: aegis-restore}
spec:
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001}
  containers:
    - name: restore
      image: ghcr.io/underratedgitter/aegis:2.3.0
      command: ["sleep", "3600"]
      volumeMounts:
        - {name: data, mountPath: /data}
        - {name: backups, mountPath: /backups, readOnly: true}
  volumes:
    - {name: data, persistentVolumeClaim: {claimName: aegis-data}}
    - {name: backups, persistentVolumeClaim: {claimName: aegis-backups}}
EOF
kubectl -n aegis wait --for=condition=Ready pod/aegis-restore --timeout=120s

kubectl -n aegis exec aegis-restore -- ls -l /backups          # pick a file
kubectl -n aegis exec aegis-restore -- sh -ec '
  cp /data/aegis.db /data/aegis.db.before-restore              # keep what is there, just in case
  rm -f /data/aegis.db-wal /data/aegis.db-shm
  cp /backups/aegis-<timestamp>.db /data/aegis.db
  python -c "import sqlite3; print(sqlite3.connect(\"/data/aegis.db\").execute(\"PRAGMA integrity_check\").fetchone()[0])"'

kubectl -n aegis delete pod aegis-restore
kubectl -n aegis scale deploy/control --replicas=1
kubectl -n aegis rollout status deploy/control
```

Removing `aegis.db-wal` and `aegis.db-shm` matters: a write-ahead log left over from the old database would be applied on top of the restored file. The integrity check should print `ok`. The control plane applies any migrations the backup is missing when it starts, and refuses a backup written by a newer release than the image you run. Delete `/data/aegis.db.before-restore` once the restored state looks right. `tests/test_backup_restore.py` exercises these steps (backup, restore over a crashed database with a stale WAL, read the rows and principals back).

### Principals in production

Give every operator their own principal instead of sharing `AEGIS_API_KEY`: the audit trail then names a person rather than a typed approver, and one credential can be revoked without disturbing anyone else. The shared key stays the bootstrap **admin** credential: keep it in your secret store, use it to create, rotate and disable principals, and for break-glass access when nobody can sign in. With `AEGIS_API_KEY` unset the control plane is an open demo (and refuses principal management with 503), so production always sets it.

Pick the smallest role that does the job (matrix in [Principals and roles](api.md#principals-and-roles)): `auditor` for incident and audit review, `viewer` for operational dashboards, `responder` for whoever investigates and resolves, `approver` for whoever may approve and execute fixes, `admin` for principals, chaos and notification settings. Remember that a `viewer` cannot read the audit log either, because reading it needs `audit:read`.

```bash
# Mint a principal; the token is printed once and cannot be recovered.
curl -sS -X POST "$AEGIS_URL/api/principals" \
  -H "Authorization: Bearer $AEGIS_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name": "ada", "role": "approver"}'

# Rotate or revoke without restarting Aegis.
curl -sS -X POST "$AEGIS_URL/api/principals/2/rotate" -H "Authorization: Bearer $AEGIS_API_KEY"
curl -sS -X POST "$AEGIS_URL/api/principals/2/disable" -H "Authorization: Bearer $AEGIS_API_KEY"
```

Hand the token over out of band, store it in the same vault as other credentials, and never put it in a URL, a ticket or a shell history. The database holds only SHA-256 hashes, so a lost token is rotated rather than recovered, and a leaked one is rotated immediately: the old value stops authenticating on the next request. Rotate on a schedule you can defend (90 days is a common choice), whenever someone changes role, and on offboarding. Prefer `disable` over deletion — there is no delete endpoint — so the principal stays visible in `GET /api/principals` and its past actions stay attributed.

Principals live in the SQLite database, so they travel with it: `make backup` captures them, a restored volume restores them, and the tokens keep working because the hashes come back with the rows. Treat those backups as credentials. A principal created in a restored copy is just as valid, so rotate after restoring a database you do not fully trust. The control room's Settings view lists principals, mints tokens and offers rotate, enable and disable; it never shows a token after the moment it is created.

## Reliability

The engine is built to keep running when its dependencies do not.

- **Timeouts and retries.** Prometheus queries use a 1 s connect and 3 s read timeout. They are idempotent reads, so transport errors and HTTP 429/502/503/504 are retried up to 3 attempts in total, with 0.25 s then 0.5 s backoff. After a query exhausts its retries, further Prometheus queries fail fast for 10 s instead of each waiting out the full retry budget. The services' admin API (remediation) uses a 2 s connect and a configurable read timeout (`AEGIS_REMEDIATION_TIMEOUT_SECONDS`, default 5) and is retried with exponential backoff; see [Remediation safety](remediation.md#remediation-safety).
- **Circuit breakers.** Prometheus and Loki fail fast for 10 s after a failed call (Prometheus: after a query exhausts its retries), and the LLM is skipped for 60 s after 3 consecutive failures (local investigation is used meanwhile; `fallback_reason` says "circuit open"). After the cooldown one probe call decides whether the breaker closes. Breaker states are shown in `/api/engine/status`, the Settings view and `aegis_breaker_open`.
- **Outages do not close incidents.** If a rule's Prometheus query fails, the engine skips it: the anomaly baseline is not updated, no healthy cycle is counted, and the incident gets one `telemetry_unavailable` event. Incidents only auto-resolve after consecutive successful, below-threshold readings.
- **No flapping.** A rule must breach for `AEGIS_DETECTION_CYCLES` consecutive cycles (default 2) before an incident opens, and an open incident resolves only after `AEGIS_RESOLUTION_CYCLES` consecutive healthy cycles, so a value oscillating around its threshold neither opens nor closes anything. A cycle where the signal cannot be read breaks the breach streak. The `slo_burn_*` alerts open on the first breach, because each needs two windows over its burn rate.
- **Burn-rate alerts lag on purpose.** A `slo_burn_*` alert clears only when its short window does (5 m, 30 m or 6 h after the errors stop), and an incident it joined stays open until then. So remediation is verified on the live signals of the same cause instead, and an alert still firing from an incident resolved within that short window opens nothing new. If recorded ratios that Aegis has read before disappear, that counts as missing data; rules that were never loaded do not.
- **Empty is not healthy.** An empty Prometheus result counts as healthy only while the checkout target answers scrapes (the `checkout_down` rule, which needs a scrape job named `checkout` as in `observability/prometheus.yml`); otherwise the signal is "unavailable" and, like an error, never resolves an incident. A checkout target that stops answering scrapes opens a `service:checkout` incident. If any signal stays unavailable for `AEGIS_BLIND_SECONDS` (default 300), one `telemetry:blind` incident lists the blind rules; it skips the investigator and resolves when the signals return. A stopped checkout is not blindness: when Prometheus confirms the target is down, the series that vanished with it do not count towards the blind timer (the `service:checkout` incident already says so). `IncidentEngine.signal_states` holds each rule's latest state (`ok`, `breaching`, `unavailable`).
- **One incident per root cause.** Evaluation cycles are serialised, so concurrent or manual runs cannot open duplicates, and correlation reads the database, so restarts cannot either. Checkout symptoms stay attached to an open `dependency:inventory` incident until the dependency errors fall to half the threshold. A root cause that returns within `AEGIS_REOPEN_COOLDOWN_SECONDS` (default 300) of resolving reopens that incident (a `reopened` event) instead of opening a new one; `closed` incidents are never reopened. When a higher-severity rule fires on an incident that is already active (for example `checkout_down`, high, after `checkout_p95_latency`, medium) the incident takes the higher severity and that rule's title and records a `severity_raised` event; severity never goes back down while the incident is active.
- **Anomaly scores stay sane.** The z-score detector needs at least 2 (default 5) samples, ignores NaN, infinite and absurdly large values, treats float noise on a flat baseline as no change, and stores an outlier at the threshold rather than its full size so one huge spike cannot mask the next real one.
- **An outage does not hide the next anomaly.** Scores use the median and the median absolute deviation (MAD) of the last 30 readings: `0.6745 × |value − median| / MAD`, unusual from 3. When over half of them are equal the MAD is zero, and the z-score above is used. A signal with a `season` is scored on what is left after taking out the median reading at that time of day or week (UTC, 15-minute slots within half an hour, up to 4 past seasons). That history is in memory: until a full season has passed since the control plane started, the z-score above is used. Scores appear in incident evidence; they do not open incidents.
- **No fix for what a fix cannot reach.** `telemetry:blind` incidents and incidents whose latest signal is `checkout_down` get an investigation without a recommendation (the LLM is not asked) and stay `open` for an operator; approving or executing one that already had a recommendation answers HTTP 409.
- **Verification reads like detection.** After a remediation, an empty result counts as cleared only while checkout answers scrapes; an unreadable or empty-without-liveness signal is never "cleared", so with Prometheus down (breaker open) the verification ends `unverified` and the incident is escalated instead of being reported fixed. `aegis_remediation_executions_total` counts `executed`, `failed`, `dry_run`, `verified` and `escalated`.
- **Blind engine is degraded.** While any signal is unreadable the engine reports `degraded` (reason lists the signals) even though its loop is healthy, and `/api/engine/status` exposes every signal's state under `signals`.
- **One failure does not stop the loop.** Each rule is evaluated independently; engine errors are logged (with traceback) and the next cycle runs after `AEGIS_POLL_SECONDS` (minimum 1 s). A crashed investigation records an `agent_error` event and returns the incident to `open`. Incidents left in `investigating` by a restart are investigated again at startup.
- **Bounded concurrency.** Each cycle reads its signals in parallel on at most 8 threads (results are evaluated in catalog order, so incidents do not depend on which read returns first), and at most 4 investigations run at once; the rest queue. Investigations still queued at shutdown are dropped and resume on the next start, because their incidents are still `investigating`.
- **Redacted before it leaves.** Everything sent to the model (the incident summary and every tool result) passes through `aegis/redact.py` first: email addresses, IPv4 and IPv6 addresses, bearer and `Authorization` credentials, JWTs, common API key formats, `password=`/`token=`/`api_key=` style values and 32+ character hex strings become `[redacted:<kind>]`. It is a pattern filter, not a guarantee: a secret with no recognisable shape gets through, and internal addresses the model might have used are hidden too. There is no switch to turn it off. Settings → AI requests, `GET /api/ai` and the startup log say where requests go: leaving `OPENAI_API_KEY` unset (and `AEGIS_AI_PROVIDER` off `ollama`) keeps every investigation local, and the same filter applies whichever provider answers. The stored incident evidence and logs are not redacted.
- **AI providers.** `AEGIS_AI_PROVIDER` picks who answers the tool-calling investigation. `auto` (default) and `openai` use OpenAI, or the gateway in `OPENAI_BASE_URL`, only while `OPENAI_API_KEY` is set; `ollama` uses the server at `AEGIS_OLLAMA_URL` with `AEGIS_OLLAMA_MODEL` (OpenAI-compatible `/v1/chat/completions`, no credentials sent, and the model must support tool calling) and is never chosen implicitly; `none` always runs the deterministic investigator. The provider only returns text and tool requests: tool allowlist, redaction, budgets, circuit breaker, validation against the remediation allowlist and human approval are in the investigator and identical for every provider. The Ollama server is trusted with the same redacted prompts OpenAI would see, so point it at a host you control; it is not retried, and an unreachable server falls back to the local investigator like any other failure.
- **Bounded LLM investigator.** With a provider configured, each request times out after 20 s (one SDK retry for OpenAI), the whole investigation has a 60 s budget, at most 6 tool rounds with 8 tool calls each, tool results are cut to 8,000 characters and the whole prompt to 60,000. Any breach, malformed answer, or recommendation outside the remediation allowlist falls back to the local investigator, and the reason is stored as `fallback_reason`. Tool errors are returned to the model rather than aborting. Logs, metrics and runbooks are treated as untrusted input: the system prompt says so, the metrics tool takes only the names of Aegis's own queries (no PromQL), the logs tool returns just `ts`, `level`, `service`, `message`, `status`, `duration_ms`, `fault` and `dependency` (values cut to 200 characters; request ids and routes are left out), `read_runbook` accepts only the runbooks that exist, and `find_similar_incidents` takes only a limit and returns finished incidents: those with the same root cause first, then related ones. Client-supplied `X-Request-Id` values are kept only if they are 1-64 characters of letters, digits, `.`, `_` or `-`. `fallback_reason` holds the error class (and HTTP status), not library error text.
- **Incident memory.** An investigation and the incident page list finished incidents with the same root cause, newest first. Free places go to incidents with another root cause that read alike, ranked by the words their summaries (signal, hypothesis, fix, outcome) share with this incident (BM25, no model; at least two words in common, among the newest 500). They are labelled with their root cause and are context only: the deterministic investigator's recommendation does not depend on them.
- **No stuck incidents.** An `open` incident resolves after `AEGIS_RESOLUTION_CYCLES` quiet cycles. A `recommendation_pending` incident whose signal has also been quiet that long resolves too, with a `recommendation_expired` event, because nobody needs to approve a fix for a problem that is gone; an approval that lands first wins. `investigating`, `approved` and `executing` incidents never auto-resolve: an approved action is an operator's committed decision and an executing one is mid-flight, so they stay until executed or closed with `POST /api/incidents/{id}/resolve`. An unreadable signal never expires or resolves anything.
- **Quiet timelines.** The engine appends evidence on every poll, but an open incident's timeline gets a "Signal still active" event only when a rule starts firing for that incident or at most once per `AEGIS_SIGNAL_EVENT_INTERVAL` seconds (default 60) per rule, so a long incident does not add two events every 5 s poll. The evidence history (bounded by `AEGIS_MAX_EVIDENCE`) is unaffected.
- **No lost updates.** Investigation results, approvals and remediation results are merged into the incident under the store lock, so evidence appended while they run is kept, and two concurrent approvals cannot both succeed (the second gets HTTP 409). An approval is also refused when the recommendation is no longer the one that was reviewed.
- **Remediation failures are explicit.** A failed Execute records a `remediation_failed` event that says whether the target may have applied the request (for example after a read timeout), then returns the incident to `approved` so an operator can check and retry.
- **Notifications never block.** Delivery runs on one bounded background queue (100 events) and thread per destination, so a hung receiver cannot delay the others; it retries transport errors, HTTP 5xx and 429 with exponential backoff, and drops events with a warning if a receiver stops reading. The engine and request path only enqueue.

These limits are constants in `aegis/telemetry.py`, `aegis/agent.py`, `aegis/remediation.py` and `aegis/notifications.py`.

## Use a company AI gateway

By default Aegis sends AI requests to the public OpenAI service, and only while `OPENAI_API_KEY` is set. If your
company allows AI calls only through its own gateway or private cloud endpoint, give Aegis that address. The
gateway must offer the OpenAI **Chat Completions** interface with tool calling (`POST <address>/chat/completions`,
key sent as `Authorization: Bearer`); the Responses interface alone is not enough, nor is an address that needs a
query such as `?api-version=`.

Example: Example Corp runs a gateway at `ai-gateway.example.com`, with a certificate from its own authority, and
calls its approved model `corp-gpt`. In `.env`:

```dotenv
OPENAI_API_KEY=the-key-your-gateway-team-issued
OPENAI_MODEL=corp-gpt
OPENAI_BASE_URL=https://ai-gateway.example.com/v1
AEGIS_OPENAI_CA_FILE=/etc/aegis/openai-ca/ca.crt
```

Mount the certificate file with a `docker-compose.override.yml`:

```yaml
services:
  control:
    volumes:
      - ./example-corp-ca.crt:/etc/aegis/openai-ca/ca.crt:ro
```

After a restart, the log and Settings → AI requests say `AI requests go to your company's gateway at
ai-gateway.example.com.` On Kubernetes, put the key in `aegis-secrets` and the certificate in a ConfigMap:

```bash
kubectl -n aegis create configmap aegis-openai-ca --from-file=ca.crt=example-corp-ca.crt
# Helm: this sets both settings and mounts the certificate.
helm upgrade aegis deploy/helm/aegis --namespace aegis --reset-then-reuse-values \
  --set openai.baseUrl=https://ai-gateway.example.com/v1 --set openai.caConfigMap=aegis-openai-ca \
  --set config.OPENAI_MODEL=corp-gpt
# Kustomize: uncomment the two settings in deploy/k8s/base/configmap.yaml and the openai-ca mount and
# volume in deploy/k8s/base/control-plane.yaml, and set OPENAI_MODEL in the ConfigMap.
```

- **Address.** Include the path the gateway expects, usually `/v1`. It must be https (http only for `localhost`,
  `127.0.0.1` or `::1`) and hold no user name, password, query or fragment; startup fails otherwise.
- **Certificate.** Leave `AEGIS_OPENAI_CA_FILE` empty for a publicly trusted certificate. When it is set, only the
  authorities in that file are trusted, and only for these requests. Certificate checks cannot be switched off.
- **Key.** It goes to the configured address only. Redirects are never followed, and the key is removed from error text.
- **Proxy.** `HTTPS_PROXY` and `NO_PROXY` are honoured as before, except that requests to this computer never use a proxy.
- **Failure.** If the gateway fails, times out or answers in another format, the built-in rules investigate, and the
  incident page shows the reason.

## Releases

Aegis follows [Semantic Versioning](https://semver.org/). Release notes live in
[`CHANGELOG.md`](../CHANGELOG.md), and a release is cut by pushing a `v<version>` tag (for example
`v1.0.0`). The release workflow re-runs lint, type-check and the test suite, builds and checks the
wheel and sdist, publishes the container image, and creates the GitHub release from the matching
changelog section. The tag must equal the `version` in `pyproject.toml`.

Install the package without Docker when you already have the telemetry stack and runbooks:

```bash
pip install .                 # or: pip install dist/aegis-2.3.0-py3-none-any.whl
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

The published image is `ghcr.io/underratedgitter/aegis:2.3.0` (also `:2.3` and `:2`). Compose
still builds locally, so the demo needs no registry access.

## Kubernetes deployment

[`deploy/k8s/base`](../deploy/k8s/base) is a Kustomize base for the control plane and the two demo
services. It
assumes Prometheus and Loki already exist in the cluster (defaults:
`prometheus.monitoring.svc.cluster.local:9090` and `loki.monitoring.svc.cluster.local:3100`), stores
SQLite on a 1 GiB `ReadWriteOnce` claim, and terminates TLS at an NGINX ingress with a cert-manager
certificate.

```bash
kubectl create namespace aegis
kubectl -n aegis create secret generic aegis-secrets \
  --from-literal=AEGIS_API_KEY="$(openssl rand -hex 32)"
# A different value: the control plane sends it to the services, which never see AEGIS_API_KEY.
kubectl -n aegis create secret generic aegis-service-secrets \
  --from-literal=AEGIS_SERVICE_KEY="$(openssl rand -hex 32)"
# Set your host in both deploy/k8s/base/configmap.yaml and deploy/k8s/base/ingress.yaml first.
kubectl apply -k deploy/k8s/base
kubectl -n aegis rollout status deploy/control
```

The control plane runs as exactly one replica here: the incident engine and the SQLite writer are in
that process (see [Several replicas](#several-replicas) for PostgreSQL), so the Deployment uses `replicas: 1` with `strategy: Recreate`. The image tag in
`deploy/k8s/base/kustomization.yaml` is kept equal to the package version by
`tests/test_k8s_manifests.py`. Add `OPENAI_API_KEY`, `AEGIS_WEBHOOK_URL`/`AEGIS_WEBHOOK_SECRET`,
Slack, PagerDuty, Opsgenie, Teams, SMTP, Datadog or CloudWatch credentials to the `aegis-secrets` Secret; they are imported with `envFrom`. The
demo services import only `aegis-service-secrets`, so they never hold the admin key; keep it that way
for any service you point `admin_url` at. The
manifests use `exec` probes that call `127.0.0.1` inside the container, because kubelet HTTP probes
run from the node and Aegis rejects unknown `Host` headers; keep the ingress hostname in
`AEGIS_ALLOWED_HOSTS`. Behind the ingress every request comes from an ingress controller pod, so set
`AEGIS_FORWARDED_ALLOW_IPS` in the ConfigMap to the network those pods run in (the commented example
in `configmap.yaml`); otherwise one client's failed keys lock every user out and the audit log
records the ingress address. Do not use `*` while anything other than the ingress can reach the
`control` Service. The demo services are included for a self-contained demo;
drop `demo-services.yaml` and point `CHECKOUT_URL` / `INVENTORY_URL` at real services otherwise.
Container logs go to stdout; ship them with your cluster's log collector, or run Promtail as a
DaemonSet, so Loki receives the JSONL access and fault logs.

### Helm chart

[`deploy/helm/aegis`](../deploy/helm/aegis) deploys the same control plane as the Kustomize base, without the
demo services, from `values.yaml`: the Deployment (fixed at one replica with `Recreate`, for the reason
above, so there is no replica value), Service, ConfigMap, data claim, the nightly backup CronJob with its
own claim, an optional Ingress and an optional PrometheusRule carrying the alerts from
`deploy/k8s/monitoring`. The chart never creates Secrets: create `aegis-secrets` and
`aegis-service-secrets` as in the commands above and name them in `secrets.existingSecret` and
`secrets.existingServiceSecret`.

```bash
kubectl create namespace aegis   # then create the two Secrets in it, as above
helm install aegis deploy/helm/aegis --namespace aegis \
  --set ingress.enabled=true --set 'ingress.hosts[0].host=aegis.example.com' \
  --set prometheusUrl=http://prometheus.monitoring.svc.cluster.local:9090 \
  --set lokiUrl=http://loki.monitoring.svc.cluster.local:3100
```

Ingress hosts are added to `AEGIS_ALLOWED_HOSTS` for you; any other `AEGIS_*` setting goes under
`config` (see [Configuration](configuration.md)), and `catalog.content` mounts a
[service catalog](catalog.md). The image defaults to the chart's `appVersion`, which
`tests/test_helm_chart.py` keeps equal to the package version. Set `prometheusRule.enabled=true` or `serviceMonitor.enabled=true` only where the
PrometheusRule or ServiceMonitor CRD exists; `prometheusRule.job` defaults to the Service name, which is the
job a ServiceMonitor gives the scrape. To require a token on `/metrics`, create a Secret holding it and set
`secrets.existingMetricsSecret` (and `secrets.metricsSecretKey` if the key is not `AEGIS_METRICS_TOKEN`): the pod
reads it as `AEGIS_METRICS_TOKEN` and the ServiceMonitor sends it. `networkPolicy.enabled=true` limits ingress to the
control plane's port from `networkPolicy.ingressFrom` (the `monitoring` and `ingress-nginx` namespaces by default;
needs a CNI that enforces NetworkPolicy). Pods mount no ServiceAccount token. Check a change with `helm lint --strict deploy/helm/aegis` and `helm template`;
the test suite does both when `helm` is installed.

### Monitoring

With kube-prometheus-stack installed, `kubectl apply -k deploy/k8s/monitoring` adds a
ServiceMonitor that scrapes the control plane and demo services on `/metrics`. It carries
`release: kube-prometheus-stack`; change that label to match your Prometheus
`serviceMonitorSelector`. The ServiceMonitor CRD must exist before you apply it. Prometheus scrapes a pod by its IP, which is not in
`AEGIS_ALLOWED_HOSTS`; `/metrics` alone skips the Host-header check for that reason (its token, if set, still applies).

`kubectl apply -k deploy/k8s/networkpolicy` is an optional NetworkPolicy for the Kustomize base: ingress to port 8000
only, from the same namespace, `monitoring` and `ingress-nginx`. Edit its namespace selectors to match your cluster; it
needs a CNI that enforces NetworkPolicy, and egress is left open.

The same command adds a PrometheusRule with alerts about Aegis itself. It needs the
PrometheusRule CRD, and its `release: kube-prometheus-stack` label must match your Prometheus
`ruleSelector`. The rules live in [`observability/aegis-alerts.yml`](../observability/aegis-alerts.yml),
which Compose's Prometheus also loads (a copy of its groups is in
`deploy/k8s/monitoring/base/prometheusrule.yaml`; edit both together, a test keeps them equal):

| Alert | Fires when |
|-------|------------|
| `AegisControlPlaneDown` | Prometheus cannot scrape the `control` job for 2 minutes. |
| `AegisEngineStalled` | No engine cycle has succeeded for 5 minutes. |
| `AegisEngineNotOk` | `aegis_engine_up` has been 0 (degraded, stalled or stopped) for 10 minutes. |
| `AegisNotificationsDropped` | A notification destination's queue overflowed in the last 15 minutes. |
| `AegisDatabaseLarge` | `aegis_database_size_bytes` is above 500 MB (the default claim is 1 GiB). |
| `AegisNotReady` | Kubernetes only: the `control` container has failed readiness for 5 minutes. |
| `AegisDataVolumeFilling` | Kubernetes only: the `aegis-data` claim is over 85% full. |
| `AegisBackupStale` | Kubernetes only: the `backup` CronJob's last success is more than 36 hours old (a CronJob that has never succeeded has no such series and is not caught). |

It also adds a second PrometheusRule, `aegis-slo`, with the recording rules behind the demo's `slo_burn_*`
alerts. That file and [`observability/slo-rules.yml`](../observability/slo-rules.yml), which Compose loads, are
generated: run `make slo-rules` instead of editing them. The Helm chart does not include it; apply
`deploy/k8s/monitoring/base/slo-rules.yaml`, or the output of `python -m aegis.slo_main --kubernetes my-catalog.toml`
for your own catalog. `promtool test rules tests/slo_rules_promtool.yml` checks what the rules compute.

The Kubernetes-only alerts read kube-state-metrics and kubelet volume metrics, which kube-prometheus-stack
provides and Compose does not; without those series they never fire. Adjust the thresholds in the rules
file to match your claim size and backup schedule. `promtool check rules observability/aegis-alerts.yml`
validates the file; CI checks its structure and that every `aegis_*` metric it names is exported.

For the staging namespace, apply `deploy/k8s/monitoring/overlays/staging` instead; it creates the
same ServiceMonitor in `aegis-staging` so it selects the staging Services. Prometheus must watch the
`aegis-staging` namespace for ServiceMonitors, which kube-prometheus-stack does by default.

### Remediation through the Kubernetes API (optional)

Aegis mounts no ServiceAccount token unless you opt in. [`deploy/k8s/remediation`](../deploy/k8s/remediation/kustomization.yaml) derives from the base, adds a ServiceAccount named `aegis-control` and mounts its token, and sets `AEGIS_KUBERNETES_ENABLED` and `AEGIS_KUBERNETES_NAMESPACES`; [`deploy/k8s/remediation/target-namespace/role.yaml`](../deploy/k8s/remediation/target-namespace/role.yaml) is the namespaced Role and RoleBinding to apply, after setting the namespace, in each namespace Aegis may act in. Enabling it allows nothing by itself: the catalog's `[services.kubernetes]` entries and explicit `service:action` entries in `AEGIS_REMEDIATION_ALLOWED_ACTIONS` are still required. The `remediation` directory is applied with `kubectl apply -k deploy/k8s/remediation` instead of the base. See [Kubernetes remediation](remediation.md#kubernetes-remediation).

### Staging overlay

[`deploy/k8s/overlays/staging`](../deploy/k8s/overlays/staging) reuses the base with a separate
`aegis-staging` namespace, `staging.aegis.example.com` and a staging certificate, 7-day retention, a
512 MiB claim and `AEGIS_REMEDIATION_DRY_RUN=true`:

```bash
kubectl create namespace aegis-staging
kubectl apply -k deploy/k8s/overlays/staging
```

Use it as the template for another environment with its own host, issuer, retention and resources.

### Production overlay

[`deploy/k8s/overlays/production`](../deploy/k8s/overlays/production) is the production template: the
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
