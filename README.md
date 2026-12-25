<div align="center">

<img src="docs/images/aegis-mark.svg" width="88" height="88" alt="Aegis">

# Aegis

**An AI SRE copilot that turns your Prometheus and Loki signals into investigated incidents and human-approved fixes.**

[![Tests](https://github.com/underratedgitter/Aegis/actions/workflows/tests.yml/badge.svg)](https://github.com/underratedgitter/Aegis/actions/workflows/tests.yml)
[![Kubernetes smoke](https://github.com/underratedgitter/Aegis/actions/workflows/k8s-smoke.yml/badge.svg)](https://github.com/underratedgitter/Aegis/actions/workflows/k8s-smoke.yml)
[![Release](https://img.shields.io/github/v/release/underratedgitter/Aegis?color=5eead4&labelColor=111823)](https://github.com/underratedgitter/Aegis/releases)
![Python 3.11 to 3.15](https://img.shields.io/badge/python-3.11%20to%203.15-5eead4?labelColor=111823)

[Quickstart](#quickstart) · [Watch your services](#watch-your-own-services) · [Safety](#safety-built-in) · [Docs](docs/README.md)

<img src="docs/images/incident.png" alt="An Aegis incident: the agent's hypothesis, cited evidence and a fix waiting for human approval" width="100%">

</div>

When a signal breaks its threshold, Aegis opens one incident per root cause, investigates it with your metrics, logs and runbooks, and proposes a bounded fix. Nothing changes until a named person approves it, and every fix is verified against the signal that fired.

It runs without an AI key: a deterministic investigator does the full workflow, and setting `OPENAI_API_KEY` (or `AEGIS_AI_PROVIDER=ollama` for a local model) adds a tool-calling one on top. Aegis works alongside your alerting, on-call and change-management tools rather than replacing them.

## How an incident moves

```mermaid
flowchart LR
    D[Detect<br/>signal over threshold<br/>for K cycles] --> C[Correlate<br/>one incident<br/>per root cause]
    C --> I[Investigate<br/>metrics, logs,<br/>runbooks, history]
    I --> A{Approve<br/>a named human}
    A --> F[Fix<br/>allowlisted action,<br/>run exactly once]
    F --> V[Verify<br/>signal back under<br/>threshold, or escalate]
```

Checkout errors caused by a failing inventory service become **one** `dependency:inventory` incident, not two. If the evidence does not support a safe action, Aegis says so and leaves the incident with an operator.

## Quickstart

Try it on the bundled demo: a checkout service, the inventory service it calls, and Prometheus, Loki and Grafana in Docker Compose.

```bash
git clone https://github.com/underratedgitter/Aegis.git && cd Aegis
cp .env.example .env
make start
```

The control room opens at <http://localhost:8000> (API docs at <http://localhost:8000/docs>, Grafana at <http://localhost:3001>). Paste the `AEGIS_API_KEY` that `make start` wrote to `.env`, open **Chaos lab**, break inventory, and watch the incident arrive, get investigated and wait for your approval.

Prefer a package? Install the wheel from the [latest release](https://github.com/underratedgitter/Aegis/releases) and follow [Run from the wheel](docs/getting-started.md#run-from-the-wheel-no-docker), or run `ghcr.io/underratedgitter/aegis:2.3.0`. `make start` needs Docker with Compose, `python3` and `curl`, and tells you which is missing.

## Watch your own services

Describe your services in a TOML catalog and point `AEGIS_CATALOG_PATH` at it:

```toml
[[services]]
name = "payments"
liveness = "payments_down"     # tells "no traffic" apart from "down"
logs = '{job="payments"}'        # read from Loki for investigations

[[signals]]
name = "payments_error_rate"
title = "Payments error rate is elevated"
severity = "high"
service = "payments"
cause = "service:payments"
query = 'sum(rate(http_requests_total{job="payments",code=~"5.."}[2m])) / clamp_min(sum(rate(http_requests_total{job="payments"}[2m])), 0.001)'
threshold = 0.05

[[signals]]
name = "payments_down"
title = "Payments is not answering metric scrapes"
severity = "high"
service = "payments"
cause = "service:payments"
query = '1 - min(up{job="payments"})'
threshold = 0.5

[[causes]]
key = "service:payments"
hypothesis = "Payments is failing on its own; its dependencies look healthy."
runbook = "payments-high-error-rate"
```

That is a complete catalog. Signals, liveness checks, dependency correlation, runbooks, fixes, the metric panel and the SLO all come from it, and it is validated at startup. Prometheus and Loki can sit behind a bearer token, basic auth or a Loki tenant. The full example is [`examples/payments-catalog.toml`](examples/payments-catalog.toml), and the reference is [Service catalog](docs/catalog.md).

## What you get

- **Detection that waits for proof.** Threshold alerts that must hold for several cycles, a robust anomaly score per signal that can follow a daily or weekly pattern, and an SLO burn-rate alert (6x over 2 minutes by default) that opens an incident before the error rate itself looks alarming. Multiwindow burn-rate alerts (14.4x over 1 h, 6x over 6 h, 1x over 3 d) catch the slow burns that short rule misses.
- **An investigator that cites its sources.** Five read-only tools (current metrics, recent logs, runbooks, the incident timeline and past incidents), and every claim in an investigation points at the evidence behind it.
- **Memory.** An investigation reads finished incidents with the same root cause and says what fixed them last time.
- **Postmortems for free.** Every resolved incident downloads as a Markdown postmortem with its timeline, evidence, fix and verification.
- **Notifications.** Signed webhooks, Slack, PagerDuty, Opsgenie, Microsoft Teams and email for opened, resolved and escalated incidents, with per-destination quiet hours. Each is off until you configure it. Mobile push is not included.
- **Roles and sign-in.** Named principals with five roles (auditor, viewer, responder, approver, admin), and optional OIDC single sign-on that maps IdP groups onto them ([Single sign-on](docs/sso.md)).
- **Your existing alerts.** An Alertmanager webhook receiver turns the alerts you already run into tracked, notified, investigated incidents, with findings only and no automated fix ([API reference](docs/api.md#alertmanager)).
- **History.** Incidents, events and the audit trail live in SQLite (or PostgreSQL when you set `AEGIS_DATABASE_URL`), with MTTR on the overview.

## Safety built in

| Guarantee | What it means |
|---|---|
| **A human approves every fix** | The agent only proposes. Execution needs a named approver and a second call, and both are in the audit log. |
| **Bounded actions** | Fixes come from a per-service allowlist. No shell, no Docker socket, no arbitrary URLs. |
| **Exactly once** | Each approval has an idempotency key, so double clicks, retries and restarts never run a fix twice. |
| **Verified or escalated** | After a fix, Aegis re-reads the signal. If it does not recover, the incident is raised to critical. |
| **Missing data is never healthy** | When Prometheus, Loki or a service goes quiet, Aegis opens a telemetry incident instead of resolving yours. |
| **Locked API** | With `AEGIS_API_KEY` set, every `/api` route needs it, reads included. |

The reasoning behind each is in [Remediation](docs/remediation.md).

## A look around

<table>
  <tr>
    <td width="50%"><img src="docs/images/overview.png" alt="Overview: open incidents, MTTR, service health and the availability SLO"></td>
    <td width="50%"><img src="docs/images/telemetry.png" alt="Telemetry: live metrics against their thresholds and recent structured logs"></td>
  </tr>
  <tr>
    <td>Overview: open incidents, MTTR, service health and the error budget.</td>
    <td>Telemetry: each signal against its threshold, and the logs investigations cite.</td>
  </tr>
</table>

## Architecture

```mermaid
flowchart LR
    subgraph yours [Your services]
        S[Services] -->|metrics| P[(Prometheus)]
        S -->|logs| L[(Loki)]
    end
    P --> E
    L --> G
    subgraph aegis [Aegis control plane]
        E[Detection engine] --> G[Investigator]
        G --> R[Approval gate]
        R --> X[Bounded executor]
        E & G & R & X --> DB[(SQLite or PostgreSQL)]
    end
    X -->|admin API or Kubernetes API| S
    R -.-> U[Control room and API]
    E -.-> N[Webhook, Slack, PagerDuty, Opsgenie, Teams, Email]
```

The executor only calls the service admin endpoints and Kubernetes Deployments named in the catalog. [Kubernetes remediation](docs/remediation.md#kubernetes-remediation) is off by default; until you enable it or the read-only [Kubernetes diagnostics](docs/kubernetes-diagnostics.md), Aegis holds no cluster credentials. Module-level detail and the full API table are in [ARCHITECTURE.md](ARCHITECTURE.md).

## Documentation

| Guide | Covers |
|---|---|
| [Getting started](docs/getting-started.md) | Running the demo, local development, troubleshooting |
| [Onboarding a team](docs/onboarding.md) | Rolling Aegis out to your services, roles and approval policy |
| [Service catalog](docs/catalog.md) | Watching your own services, Loki logs, backend credentials |
| [Configuration](docs/configuration.md) | Every environment variable, HTTP hardening, startup checks |
| [API reference](docs/api.md) | Control-plane and demo-service calls |
| [Operations](docs/operations.md) | Containers, backups, reliability, releases, Kubernetes, Helm chart |
| [Strict Kubernetes clusters](docs/kubernetes.md) | "Restricted" pod security, first Helm install, volume ownership, upgrades, outgoing network rules |
| [Single sign-on](docs/sso.md) | OIDC sign-in with Okta, Entra ID or Keycloak, group-to-role mapping |
| [Kubernetes diagnostics](docs/kubernetes-diagnostics.md) | Optional read-only pod findings in investigations, and the permissions they need |
| [Remediation](docs/remediation.md) | How a fix is approved, run, verified and audited |
| [Notifications](docs/notifications.md) | Signed webhooks, Slack, PagerDuty, Opsgenie, Teams, email, quiet hours |
| [Licensing](docs/licensing.md) | The trial, installing a license key, renewal |
| [Security policy](SECURITY.md) | Safe deployment and reporting a vulnerability |

## Status

Aegis is in **beta** and ready for pilots. It is incident response for the signals you already have, not a replacement for your alerting, on-call or change-management controls. It detects, investigates and advises on your services today. Automated fixes run against services that implement the Aegis admin API and, if you enable it, Kubernetes Deployments; the demo uses simulated faults and scaling. Named principals have one of five roles, and optional OIDC single sign-on ([docs/sso.md](docs/sso.md)) maps IdP groups onto them, but there is no user account model. Aegis is built for one organization to host itself, not as a multi-tenant service. Changes are listed in the [changelog](CHANGELOG.md).

## License

Aegis is source-available under the [Business Source License 1.1](LICENSE).

- **Free** to read, modify and use for evaluation, development, testing and pilots outside production.
- **Production use** needs a commercial license, sold yearly by invoice. To ask for a quote, [open a license request](https://github.com/underratedgitter/Aegis/issues/new?title=Commercial%20license). Issues are public, so leave out anything confidential. [Licensing](docs/licensing.md) covers installing the key and what happens when it ends.
- **Each version becomes open source** (Apache License 2.0) four years after it is published.

Versions 2.1.0 and earlier were released under the MIT License and stay under it.
