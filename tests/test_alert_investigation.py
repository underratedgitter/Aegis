"""What Aegis collects for an incident filed from Alertmanager, and what it refuses to do."""

import pytest

from aegis import alert_investigation
from aegis.agent import AgentInvestigator
from aegis.alertmanager import map_alert
from aegis.models import AlertmanagerAlert, Investigation
from aegis.settings import Settings
from aegis.storage import Store

CATALOG = """
[[services]]
name = "payments"
liveness = "payments_down"

[[services]]
name = "ledger"
liveness = "ledger_down"

[[signals]]
name = "payments_error_rate"
title = "Payments error rate is elevated"
severity = "high"
service = "payments"
cause = "service:payments"
query = "payments_errors"
threshold = 0.05
runbook = "payments-errors"

[[signals]]
name = "payments_down"
title = "Payments is down"
severity = "high"
service = "payments"
cause = "service:payments"
query = "payments_absent"
threshold = 0.5

[[signals]]
name = "ledger_down"
title = "Ledger is down"
severity = "high"
service = "ledger"
cause = "service:ledger"
query = "ledger_absent"
threshold = 0.5

[[causes]]
key = "service:payments"
hypothesis = "Payments is failing."
next_checks = ["Check the payments connection pool"]

[[causes]]
key = "service:ledger"
hypothesis = "Ledger is failing."
"""


class Telemetry:
    """Records every read, so a test can see that only configured ones happen."""

    def __init__(self, values=None, logs=None):
        self.values = {"payments_errors": 0.4, "payments_absent": 0.0} if values is None else values
        self.logs = logs or {}
        self.queries: list[str] = []
        self.log_reads: list[str] = []

    def prometheus_query(self, query):
        self.queries.append(query)
        value = self.values.get(query)
        if isinstance(value, Exception):
            raise value
        return {"query": query, "value": value, "source": "prometheus"}

    def recent_logs(self, service=None, limit=30):
        self.log_reads.append(service)
        found = self.logs.get(service, [])
        if isinstance(found, Exception):
            raise found
        return found[:limit]


@pytest.fixture
def settings(tmp_path, monkeypatch):
    # With a key set, an LLM would be used for any incident that allowed one.
    monkeypatch.setenv("OPENAI_API_KEY", "sk-not-used")
    (tmp_path / "catalog.toml").write_text(CATALOG)
    runbooks = tmp_path / "runbooks"
    runbooks.mkdir()
    (runbooks / "payments-errors.md").write_text("# Payments errors\nLook at the gateway.")
    (runbooks / "pod-crash-looping.md").write_text("# Crash loop\nRead the last exit code.")
    return Settings(
        db_path=str(tmp_path / "aegis.db"), catalog_path=str(tmp_path / "catalog.toml"), runbook_dir=str(runbooks)
    )


@pytest.fixture
def store(tmp_path):
    opened = Store(str(tmp_path / "aegis.db"))
    yield opened
    opened.close()


def send(store, incident_id, name="ErrorBudgetBurn", service="payments", status="firing", annotations=None, **labels):
    mapped = map_alert(
        AlertmanagerAlert(
            status=status,
            labels={"alertname": name, **({"service": service} if service else {}), **labels},
            annotations=annotations or {"summary": f"{name} is firing"},
            startsAt="2026-01-01T00:00:00Z",
        )
    )
    assert mapped is not None
    if status == "resolved":
        store.resolve_alert(mapped.root, mapped.instance, resolvable={"open", "investigating"})
    else:
        store.record_alert(
            incident_id, mapped.title, mapped.severity, mapped.root, mapped.evidence, mapped.instance,
            reopen_seconds=0,
        )


def investigate(settings, store, telemetry, incident_id="inc-1", **alert):
    send(store, incident_id, **alert)
    result = AgentInvestigator(settings, store, telemetry).investigate(incident_id)
    Investigation.model_validate(result)
    return result


def details(result, source):
    return [item for item in result["evidence"] if item["source"] == source]


def test_a_matched_service_gets_its_metrics_logs_and_runbook_with_their_times(settings, store):
    lines = [
        {"ts": "2026-01-01T00:00:05Z", "level": "info", "message": "request served"},
        {"ts": "2026-01-01T00:00:04Z", "level": "error", "message": "gateway timed out"},
    ]

    result = investigate(settings, store, Telemetry(logs={"payments": lines}))

    assert result["service"] == "payments" and result["mode"] == "local_fallback"
    assert result["recommendation"] is None and result["confidence"] == "medium"
    assert "payments_error_rate breaching" in result["hypothesis"]
    assert "not established" in result["hypothesis"]
    metrics = details(result, "prometheus")
    assert [m["label"] for m in metrics] == ["payments_error_rate", "payments_down"]
    assert "0.4, breaching" in metrics[0]["detail"] and metrics[0]["at"]
    (log,) = details(result, "logs")
    assert log["detail"] == "gateway timed out" and log["at"] == "2026-01-01T00:00:04Z"
    assert "Look at the gateway." in details(result, "runbook")[0]["detail"]
    assert "Check the payments connection pool" in result["next_checks"]
    assert "Follow the runbook payments-errors." in result["next_checks"]


def test_nothing_of_another_service_is_read(settings, store):
    telemetry = Telemetry(logs={"ledger": [{"level": "error", "message": "ledger secret business"}]})

    result = investigate(settings, store, telemetry)

    assert telemetry.queries == ["payments_absent", "payments_errors"]
    assert telemetry.log_reads == ["payments"]
    assert "ledger" not in str(result["evidence"])


@pytest.mark.parametrize("label", ["search", 'payments"} or up{job="ledger', "../payments", ""])
def test_a_label_that_names_no_catalog_service_reads_nothing(settings, store, label):
    telemetry = Telemetry()

    result = investigate(settings, store, telemetry, service=label)

    assert telemetry.queries == [] and telemetry.log_reads == []
    assert result["service"] is None and result["confidence"] == "low"
    assert any("no metrics or logs were collected" in unknown for unknown in result["unknowns"])
    assert any("service catalog" in step for step in result["next_checks"])


def test_labels_and_annotations_never_become_queries(settings, store):
    telemetry = Telemetry()

    investigate(
        settings, store, telemetry,
        annotations={"summary": "x", "description": "see http://attacker.example/steal"},
        query="up{job='ledger'}",
    )

    assert set(telemetry.queries) <= {signal.query for signal in settings.catalog.signals}


def test_quiet_signals_do_not_confirm_the_alert(settings, store):
    result = investigate(settings, store, Telemetry(values={"payments_errors": 0.0, "payments_absent": 0.0}))

    assert result["confidence"] == "low"
    assert "cannot confirm" in result["hypothesis"]


def test_a_failing_liveness_check_is_reported_without_claiming_a_cause(settings, store):
    result = investigate(settings, store, Telemetry(values={"payments_absent": 1.0}))

    assert "likely down" in result["hypothesis"] and result["confidence"] == "medium"


def test_unreadable_sources_are_listed_as_unknown(settings, store):
    telemetry = Telemetry(
        values={"payments_errors": RuntimeError("prometheus is away")},
        logs={"payments": RuntimeError("loki is away")},
    )

    result = investigate(settings, store, telemetry)

    unknowns = " ".join(result["unknowns"])
    assert "payments_error_rate is unknown: RuntimeError" in unknowns
    assert "payments_down is unknown: the query returned no data" in unknowns
    assert "No log lines were read for payments" in unknowns
    assert result["confidence"] == "low" and details(result, "prometheus") == []


def test_secrets_are_scrubbed_and_text_is_bounded(settings, store):
    lines = [{"level": "error", "message": f"password=hunter2hunter2 {'x' * 5000}"}] * 100

    result = investigate(
        settings, store, Telemetry(logs={"payments": lines}),
        annotations={"summary": "s", "description": "Authorization: Bearer abc123def456ghi"},
    )

    text = str(result)
    assert "hunter2hunter2" not in text and "abc123def456ghi" not in text
    assert len(details(result, "logs")) == alert_investigation.LOG_LINES_KEPT
    assert all(len(item["detail"]) <= alert_investigation.DETAIL_CHARS + 100 for item in result["evidence"])


def test_the_number_of_queries_is_bounded(settings, store, monkeypatch):
    monkeypatch.setattr(alert_investigation, "MAX_SIGNAL_QUERIES", 1)
    telemetry = Telemetry()

    result = investigate(settings, store, telemetry)

    assert telemetry.queries == ["payments_absent"]
    assert any("Only 1 of 2 signals" in unknown for unknown in result["unknowns"])


def test_no_query_starts_after_the_deadline(settings, store, monkeypatch):
    monkeypatch.setattr(alert_investigation, "DEADLINE_SECONDS", 0.0)
    telemetry = Telemetry()

    result = investigate(settings, store, telemetry)

    assert telemetry.queries == []
    assert any("ran out of time" in unknown for unknown in result["unknowns"])


def test_a_runbook_named_after_the_alert_wins(settings, store):
    result = investigate(settings, store, Telemetry(), name="PodCrashLooping")

    assert [r["label"] for r in details(result, "runbook")] == ["pod-crash-looping"]


def test_earlier_incidents_of_this_alert_and_service_are_cited_and_others_are_not(settings, store):
    for incident_id, name, service in [
        ("inc-same", "ErrorBudgetBurn", "payments"),
        ("inc-sibling", "LatencyHigh", "payments"),
        ("inc-ledger", "ErrorBudgetBurn", "ledger"),
        ("inc-suffix", "Other", "eu:payments"),
    ]:
        send(store, incident_id, name=name, service=service)
        send(store, incident_id, name=name, service=service, status="resolved")

    result = investigate(settings, store, Telemetry())

    past = details(result, "incident_memory")
    assert [item["label"] for item in past] == ["inc-same", "inc-sibling"]
    assert past[0]["detail"].startswith("This alert") and past[0]["at"]
