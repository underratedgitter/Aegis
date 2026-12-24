# Aegis documentation

The project overview, architecture and license are in the [main README](../README.md). These pages hold the detailed reference material.

- [Getting started](getting-started.md): how to start the Compose stack, run the demo workflow, set up local development and fix common problems.
- [Onboarding a team](onboarding.md): the rollout order from demo to on-call, with principals, approval policy, dry-run fixes and a handover checklist.
- [Single sign-on](sso.md): OIDC sign-in for the control room with Okta, Entra ID or Keycloak, group-to-role mapping and the session and CSRF model.
- [Service catalog](catalog.md): how to point Aegis at your own services with a TOML catalog, Loki logs and backend credentials.
- [Configuration](configuration.md): every environment variable the control plane reads, plus HTTP hardening and startup checks.
- [API reference](api.md): useful control-plane and demo-service API calls, with their routes and rate limits.
- [Operations and deployment](operations.md): containers, shutdown, engine supervision, backups, reliability behavior, releases and Kubernetes deployment.
- [Strict Kubernetes clusters](kubernetes.md): the "restricted" Pod Security Standard, what a first Helm install needs, volume ownership, upgrades and outgoing network rules.
- [Licensing](licensing.md): the trial, installing a license key, what happens when it ends, and how the vendor issues keys.
- [Release checklist](releasing.md): the version bump, pull request, tag and post-release verification used to cut a release.
- [Remediation](remediation.md): the layered safety checks around executing a fix and the design decisions behind them.
- [Proposed additional use grant](proposed-additional-use-grant.md): a draft grant of free production use for small teams, for the licensor to review. Not in force.
- [Notifications](notifications.md): signed webhooks, Slack, PagerDuty, Opsgenie, Teams and email adapters, quiet windows and the webhook receiver demo.
