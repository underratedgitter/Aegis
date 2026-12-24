# Onboarding a team

This page is the order to roll Aegis out to your own services and on-call team, from
"installed" to "someone is on call for it". Each step ends in something you can check. To
watch the workflow on the bundled demo first, start with [Getting started](getting-started.md).

## Before you start

- A Prometheus that already scrapes the services you care about, and Loki if you want log
  evidence in investigations. Both need network access from the control plane.
- A host (or a Kubernetes namespace) with a persistent volume for SQLite. The Kubernetes
  overlays are described in [Operations and deployment](operations.md).
- A secret store for `AEGIS_API_KEY` and the principal tokens you are about to mint.
- The two or three signals you already alert on, and the runbook an engineer follows when
  one of them fires. That is enough for a first week; the catalog can grow later.

## 1. Run it before letting it act

Start the control plane (the image or wheel in [Getting started](getting-started.md)), with
a real `AEGIS_API_KEY` and every fix simulated:

```bash
AEGIS_API_KEY=<generated> \
AEGIS_REMEDIATION_DRY_RUN=true \
AEGIS_DB_PATH=/var/lib/aegis/aegis.db \
aegis-control
```

Dry run runs every remediation check, records the endpoint and payload it would have
called and leaves the incident `approved`, so approval and execution can be exercised
end to end with nothing sent. See [Remediation safety](remediation.md#remediation-safety).

**Check:** `/healthz` and `/readyz` answer 200, the engine shows a fresh heartbeat in the
control room's Settings view, and `/api/engine/status` has no breaker open.

## 2. Point it at your own signals

Describe the services, signals and causes in a TOML catalog and set `AEGIS_CATALOG_PATH`;
[Service catalog](catalog.md) has the table reference and
[`examples/payments-catalog.toml`](../examples/payments-catalog.toml) a worked example. A
good first catalog is deliberately small. The control room's **Setup** page gets you started: it
checks that Prometheus and Loki answer, lists the scrape jobs Prometheus reports, and turns the
services and thresholds you pick into a starter catalog (liveness, error rate and p95 latency for
each) that you save and point `AEGIS_CATALOG_PATH` at. The page only reads, never writes the file,
and only contacts the Prometheus and Loki already configured. The queries assume
`http_requests_total` (with a `code` label) and `http_request_duration_seconds_bucket`, so edit
them if your metrics differ. Setup also sends a test notification to the destinations you have
configured.

Whatever you start from:

- signals you already page on, with the same threshold your alert uses;
- a `liveness` signal for each service that owns signals, so "no traffic" is not mistaken
  for "down";
- `logs` on the services you want the investigator to quote;
- `[[causes]]` with the runbook the team actually follows.

The catalog is validated at startup: a typo stops Aegis with a message naming the problem
rather than producing a quiet, wrong incident.

**Check:** the Telemetry view shows your queries returning values, and one deliberate
failure (in staging) opens a single incident whose hypothesis names the runbook you wrote.

## 3. Give people credentials

The shared `AEGIS_API_KEY` is the bootstrap **admin** credential: keep it in the vault,
use it to manage principals, and hand it to at most one or two people for break-glass.
Everyone else gets a named principal, so the audit trail names a person:

| Role | Give it to |
|------|-----------|
| `auditor` | Reviewers who need incidents and the audit log only |
| `viewer` | Anyone who only needs operational dashboards |
| `responder` | Whoever is on call and investigates or resolves incidents |
| `approver` | Whoever may approve and execute fixes, and read the audit log |
| `admin` | The people who manage principals and settings |

```bash
curl -sS -X POST "$AEGIS_URL/api/principals" \
  -H "Authorization: Bearer $AEGIS_API_KEY" -H 'Content-Type: application/json' \
  -d '{"name": "ada", "role": "approver"}'
```

Use a stable per-person name (`ada`, or `ada-laptop` if one person has several clients).
The token is printed once: put it straight into the vault and hand it over out of band.
Note that `viewer` and `responder` do not include `audit:read`, so those roles see a
restricted audit view by design. Rotation, revocation and backups are covered in
[Principals in production](operations.md#principals-in-production).

If your company has an identity provider, people can sign in with it instead of holding a
token: see [Single sign-on](sso.md), which maps IdP groups to these roles and records
`oidc:<name>` with `actor_verified: true`. Keep tokens for automation.

**Check:** each person opens the control room, pastes their token, and the header reads
`Signed in as <name> (<role>)`; `GET /api/me` returns the same role and permission list.

## 4. Write down who may approve

Approval is the product's safety boundary, so it should not be decided per incident. Before
turning fixes on, agree on:

- which roles may approve, and whether the person who investigated may also approve;
- what "verified" means for each service (Aegis reads the signal back; a human confirms the
  side effects that metrics cannot see);
- what happens when verification escalates — who is paged, and with which runbook.

Approvals, executions and resolutions made with a principal's token (or a single sign-on session) record that principal's
name, whatever the request body says, and are marked `actor_verified: true`. The shared
`AEGIS_API_KEY` cannot tell people apart: it records the name typed in the request body
with `actor_verified: false`, and the audit entry names `operator` as the principal. Only
verified entries prove who approved, so give every approver their own token (step 3) and
keep the shared key for break-glass use; the policy is then enforceable from the audit log
afterwards.

## 5. Route the incidents somewhere a human looks

Configure signed webhooks, Slack, PagerDuty, Opsgenie, Teams or email in [Notifications](notifications.md), and set
quiet windows so a non-production environment does not page at night. Deliveries, retries
and per-destination pauses are visible in Settings, with a CSV export.

**Check:** use **Test** in Settings for each destination and confirm the message arrives in
the channel or service the on-call engineer actually reads.

## 6. Turn fixes on when you trust it

Automatic fixes only reach services whose catalog entry has an `admin_url` and that
implement the Aegis admin API; everything else stays advisory and open for a person. When
you are ready:

1. point `admin_url` at one staging service that implements the admin API;
2. keep `AEGIS_REMEDIATION_DRY_RUN=true` for a week of real detections;
3. compare the recorded payloads with what you would have run by hand;
4. set `AEGIS_REMEDIATION_ALLOWED_ACTIONS` explicitly, then turn dry run off.

## The first few weeks

- **Tune thresholds, not code.** A signal that pages twice for one cause usually needs a
  higher threshold or more `AEGIS_DETECTION_CYCLES`, not a new rule.
- **Treat runbooks as evidence.** The investigator cites the runbook named by the cause, so
  a stale one shows up as a bad hypothesis; fixing the runbook fixes the investigation.
- **Review the audit log weekly.** Filter by action (`approve`, `execute`,
  `principal_rotate`, …) and check that every execution has an approver you recognise.
- **Rehearse a restore.** Back up with `make backup` and restore once on a scratch host
  before you need to, remembering that a restored database contains working token hashes.

## Handover checklist

- [ ] `AEGIS_API_KEY` is in the vault and known to the intended break-glass holders only.
- [ ] Every operator has their own principal with the smallest role that does the job.
- [ ] Tokens rotate on a schedule you can defend, and on role change and offboarding.
- [ ] Approvers are named, and approve/execute has been exercised (dry run counts).
- [ ] Notifications reach the channel on-call reads, with quiet windows set per environment.
- [ ] Backups are scheduled, and a restore has been rehearsed.
- [ ] The catalog and its runbooks have an owner and are reviewed when services change.

Day-to-day operation (engine supervision, reliability behaviour, backups, releases and
Kubernetes) is in [Operations and deployment](operations.md).
