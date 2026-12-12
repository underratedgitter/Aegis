# Service catalog

## Watch your own services

By default Aegis watches its bundled checkout/inventory demo. To point it at your own services, describe them in a TOML **service catalog** and set `AEGIS_CATALOG_PATH`. [`examples/payments-catalog.toml`](../examples/payments-catalog.toml) is a complete, commented example.

```bash
AEGIS_CATALOG_PATH=examples/payments-catalog.toml \
PROMETHEUS_URL=http://prometheus.internal:9090 \
AEGIS_RUNBOOK_DIR=./my-runbooks \
.venv/bin/python -m aegis.control_main
```

A catalog has three tables:

| Table | Purpose |
|---|---|
| `[[services]]` | A service Aegis watches. An optional `[services.kubernetes]` table (`namespace`, `deployment`, both DNS labels) names the Deployment that [Kubernetes remediation](remediation.md#kubernetes-remediation) may act on. `logs` is a LogQL stream selector such as `{job="payments"}`: investigations and the Telemetry view read that service's recent lines (last hour) from Loki at `LOKI_URL`; JSON lines keep their fields, other lines become the message. Without `logs`, Aegis reads `<name>.jsonl` from `AEGIS_LOG_DIR`, as the demo does. `liveness` (required for a service that owns signals) names the signal saying it answers scrapes; while that signal says it is up, an empty query result means "no traffic" and is healthy, otherwise it is missing data and counts towards the telemetry-blind incident. `admin_url` and `faults` are optional: set them only for a service that implements the Aegis admin API (`GET /healthz`, `POST /admin/faults/clear`, `POST /admin/scale`). |
| `[[signals]]` | A PromQL query with a `threshold`, `severity` and `direction` (`gt` or `lt`). When it breaches for `AEGIS_DETECTION_CYCLES` cycles it opens an incident under its `cause`. Optional `runbook` and `fault` refine the investigation when this signal fired. |
| `[[causes]]` | A root-cause key that incidents correlate on, with the `hypothesis`, `confidence` and `runbook` the investigator starts from. `absorbs` and `via` file a service's symptoms under a dependency while the dependency's signal breaches, so one fault opens one incident. `target` and `fault` name the automated fix; without them the cause is advisory. `action` (`clear_fault`, the default, or `restart_deployment`, `scale_deployment` with `replicas`, `rollback_deployment`) chooses a [Kubernetes fix](remediation.md#kubernetes-remediation) instead, which takes no `fault`. |

Optional `[metrics]` (named queries for the metric panel and the investigator; defaults to every non-liveness signal) and `[slo]` (`name`, `requests_query`, `errors_query`) complete it.

The catalog is validated at startup: an unknown service, cause or signal, a duplicate name, a fault the target does not list, or a non-HTTP `admin_url` stops Aegis with a message naming the problem. With a catalog, `AEGIS_REMEDIATION_ALLOWED_ACTIONS` left at its default allows every catalog service that has an `admin_url`; an explicit value may only name those services.

An investigation reads the newest lines of the incident's own services (those whose signals fired, plus the fix target), so a busy neighbour cannot crowd them out.

For a Prometheus or Loki that needs credentials, set `PROMETHEUS_BEARER_TOKEN`, or `PROMETHEUS_USERNAME` and `PROMETHEUS_PASSWORD`, and likewise `LOKI_BEARER_TOKEN` or `LOKI_USERNAME` and `LOKI_PASSWORD`. A multi-tenant Loki also needs `LOKI_TENANT_ID`, which is sent as `X-Scope-OrgID` (join tenants with `|` to query several). Each backend receives only its own credentials. Use `https://` URLs when you send credentials. In Kubernetes, add them to the `aegis-secrets` Secret, which the control plane loads with `envFrom`.

In Docker Compose or Kubernetes, mount the catalog file and your runbooks into the control-plane container (for example at `/config/catalog.toml` and `/config/runbooks`) and set `AEGIS_CATALOG_PATH` and `AEGIS_RUNBOOK_DIR` to those paths. Compose passes `AEGIS_CATALOG_PATH` through from your environment.

Services without an `admin_url` get detection, correlation, investigation, runbooks, notifications and postmortems, and no automated fix: their incidents stay `open` for an operator. When a service does have an `admin_url`, Aegis sends it `AEGIS_SERVICE_KEY` as a bearer token, just as it does to the demo services; that is the only key the service should accept. Never give a service `AEGIS_API_KEY`: it is an admin credential on the control plane, and Aegis refuses to start when the two keys are equal. Only configure admin URLs you control.
