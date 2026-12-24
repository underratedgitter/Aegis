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
| `[[signals]]` | A PromQL query with a `threshold`, `severity` and `direction` (`gt` or `lt`). When it breaches for `AEGIS_DETECTION_CYCLES` cycles it opens an incident under its `cause`. Optional `runbook` and `fault` refine the investigation when this signal fired. Set `season = "day"` or `"week"` for a signal that follows a daily or weekly pattern: the anomaly score in its evidence then compares a reading with the same time in past seasons ([details](operations.md#reliability)). |
| `[[causes]]` | A root-cause key that incidents correlate on, with the `hypothesis`, `confidence` and `runbook` the investigator starts from. `absorbs` and `via` file a service's symptoms under a dependency while the dependency's signal breaches, so one fault opens one incident. `target` and `fault` name the automated fix; without them the cause is advisory. `action` (`clear_fault`, the default, or `restart_deployment`, `scale_deployment` with `replicas`, `rollback_deployment`) chooses a [Kubernetes fix](remediation.md#kubernetes-remediation) instead, which takes no `fault`. |

Optional `[metrics]` (named queries for the metric panel and the investigator; defaults to every non-liveness signal) and `[slo]` (`name`, `requests_query`, `errors_query`) complete it. `$window` in the two SLO queries is replaced by `AEGIS_SLO_WINDOW`.

**Burn-rate alerts.** Add `service` and `cause` to `[slo]`, with `$window` in both queries, and Aegis adds three signals: `slo_burn_1h` (over 14.4x for 1 h and 5 m, high), `slo_burn_6h` (over 6x for 6 h and 30 m, high) and `slo_burn_3d` (over 1x for 3 d and 6 h, medium). They skip `AEGIS_DETECTION_CYCLES`. They read recorded error ratios, so Prometheus must load the rules that `python -m aegis.slo_main my-catalog.toml` prints (`--kubernetes` prints a `PrometheusRule`) and keep more than 3 days of data; print them again after changing the SLO queries or its name. Until the rules are loaded the three signals show as unavailable and do nothing else. A window with fewer than 0.5 requests a second is scored as if it had that many, so a few errors on an idle service do not fire.

The catalog is validated at startup: an unknown service, cause or signal, a duplicate name, a fault the target does not list, or a non-HTTP `admin_url` stops Aegis with a message naming the problem. With a catalog, `AEGIS_REMEDIATION_ALLOWED_ACTIONS` left at its default allows every catalog service that has an `admin_url`; an explicit value may only name those services.

### Other telemetry sources

A signal reads from Prometheus unless it sets `source` to `"datadog"` or `"cloudwatch"`. Its `query` is then written in that source's language, and the source must be configured, or Aegis refuses to start naming the signal. The sources are off until their credentials are set.

```toml
[[signals]]
name = "checkout_errors"
service = "checkout"
source = "datadog"
query = "sum:trace.http.request.errors{service:checkout}.as_rate()"
threshold = 5
severity = "high"
direction = "gt"
cause = "checkout_failing"
```

| Source | Settings | Query |
|---|---|---|
| `datadog` | `AEGIS_DATADOG_API_KEY` and `AEGIS_DATADOG_APP_KEY` (both required), `AEGIS_DATADOG_URL` (default `https://api.datadoghq.com`; use your site's URL, such as `https://api.datadoghq.eu`) | A Datadog metrics query over the last 5 minutes. The newest non-empty point of the first series is the reading, so aggregate in the query. |
| `cloudwatch` | `AEGIS_CLOUDWATCH_REGION`, `AEGIS_CLOUDWATCH_ACCESS_KEY_ID` and `AEGIS_CLOUDWATCH_SECRET_ACCESS_KEY` (all required), `AEGIS_CLOUDWATCH_SESSION_TOKEN` for temporary credentials, `AEGIS_CLOUDWATCH_URL` for a VPC or FIPS endpoint | A CloudWatch Metrics Insights query such as `SELECT MAX(HealthyHostCount) FROM SCHEMA("AWS/ApplicationELB", LoadBalancer)`, over the last 15 minutes at 60-second resolution. The newest value of the first series is the reading. |

Credentials are sent only in request headers, over https (http is accepted for localhost), and are never logged or returned by the API. Use a read-only key: Datadog needs the `timeseries_query` scope, and AWS needs `cloudwatch:GetMetricData`. Requests are signed with static AWS access keys; instance roles and other credential providers are not supported. After a failed read the source is skipped for 10 seconds, and a failed or empty read is missing data, never a healthy value, so an outage in Datadog or AWS shows as telemetry blindness and cannot close an incident. The `source` of each reading is recorded in incident evidence. The metric panel, SLO and remediation verification use the same readers; the SLO queries stay on Prometheus.

An investigation reads the newest lines of the incident's own services (those whose signals fired, plus the fix target), so a busy neighbour cannot crowd them out.

For a Prometheus or Loki that needs credentials, set `PROMETHEUS_BEARER_TOKEN`, or `PROMETHEUS_USERNAME` and `PROMETHEUS_PASSWORD`, and likewise `LOKI_BEARER_TOKEN` or `LOKI_USERNAME` and `LOKI_PASSWORD`. A multi-tenant Loki also needs `LOKI_TENANT_ID`, which is sent as `X-Scope-OrgID` (join tenants with `|` to query several). Each backend receives only its own credentials. Use `https://` URLs when you send credentials. In Kubernetes, add them to the `aegis-secrets` Secret, which the control plane loads with `envFrom`.

In Docker Compose or Kubernetes, mount the catalog file and your runbooks into the control-plane container (for example at `/config/catalog.toml` and `/config/runbooks`) and set `AEGIS_CATALOG_PATH` and `AEGIS_RUNBOOK_DIR` to those paths. Compose passes `AEGIS_CATALOG_PATH` through from your environment.

Services without an `admin_url` get detection, correlation, investigation, runbooks, notifications and postmortems, and no automated fix: their incidents stay `open` for an operator. When a service does have an `admin_url`, Aegis sends it `AEGIS_SERVICE_KEY` as a bearer token, just as it does to the demo services; that is the only key the service should accept. Never give a service `AEGIS_API_KEY`: it is an admin credential on the control plane, and Aegis refuses to start when the two keys are equal. Without an `admin_url` you do not need `AEGIS_SERVICE_KEY` at all ([on Kubernetes](kubernetes.md#the-key-for-watched-services)). Only configure admin URLs you control.
