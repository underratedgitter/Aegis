# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 2.x | Yes |
| 1.x | No |
| 0.x | No |

Security fixes land on the latest 2.x release. Upgrade by pulling the new image
or installing the new wheel; the SQLite schema migrates in place on startup.

## Reporting a vulnerability

Do **not** open a public issue for a security problem. Report it privately
through GitHub Security Advisories:

<https://github.com/underratedgitter/Aegis/security/advisories/new>

Include the affected version, what an attacker needs (network position,
credentials, a crafted payload), the impact, and a minimal reproduction if you
have one. You can expect an acknowledgement within a few days and a fix or a
documented mitigation as soon as the report can be verified. Please allow time
for a release before publishing details.

## Deploying Aegis safely

Aegis is designed to be reachable by a local operator. It is not hardened for
direct exposure to the public internet. Before running it anywhere shared:

- **Set `AEGIS_API_KEY`.** With it, every `/api` route needs the key, including
  the reads of incidents, logs, metrics and exports. Without it, every route (chaos,
  approve, execute, resolve, notification controls, audit) is open to anyone
  who can reach the port. Startup logs a `SECURITY WARNING` when it is unset.
- **Keep `AEGIS_BIND_ADDR=127.0.0.1`** unless a reverse proxy sits in front.
  That proxy should terminate TLS, enforce its own authentication and apply
  per-client rate limits. Set `AEGIS_FORWARDED_ALLOW_IPS` to the proxy's
  addresses: without it, Aegis's failed-key lockout and rate limits are keyed
  on the TCP peer and see every proxied client as the proxy.
- **Set `AEGIS_ALLOWED_HOSTS`** to the hostnames clients use, and
  `AEGIS_CORS_ORIGINS` only if a separate web origin must call the API.
- **Protect the backup.** `make backup` copies the whole incident database,
  including audit entries and operator names; store it like any other
  operational record.
- **Give services their own key.** The control plane sends `AEGIS_SERVICE_KEY`
  to services' admin APIs; never give a service `AEGIS_API_KEY`, which is an
  admin credential on the control plane. Startup fails if the two are equal.
- **Rotate credentials** for the Slack webhook, PagerDuty routing key, Opsgenie API key, Teams
  workflow URL, SMTP password, Datadog and AWS keys,
  `AEGIS_WEBHOOK_SECRET`, `AEGIS_API_KEY` and `AEGIS_SERVICE_KEY` if they may have leaked. The
  notification endpoints are never returned by the API.
- **Never commit `.env`.** It holds the API key and optional provider keys; it
  is git-ignored.

## Scope

Useful reports include authentication bypasses, cross-tenant or cross-host
data exposure, command or arbitrary-URL execution through remediation or the
LLM investigator, signature-verification flaws in notifications, injection
through telemetry or incident fields rendered by the control room, and
container escapes.

The following are documented design limits rather than vulnerabilities:
single-key authentication with no user accounts or RBAC; simulated faults and
simulated scaling only; no built-in TLS (terminate it at a proxy); and the
in-memory, per-process nature of the failed-key and request-rate counters.
