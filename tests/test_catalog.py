"""The service catalog: Aegis watches whatever services it describes, not only the demo."""

import dataclasses
import textwrap
from pathlib import Path

import pytest

from aegis.agent import AgentInvestigator
from aegis.incidents import RULES, IncidentEngine, rules_for
from aegis.remediation import RemediationError, RemediationExecutor, no_remediation_reason
from aegis.settings import Settings, SettingsError
from aegis.storage import Store
from aegis.telemetry import Telemetry

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "payments-catalog.toml"

# The example catalog plus an admin API on ledger, so a fix can be proposed and executed.
REMEDIABLE = (
    EXAMPLE.read_text()
    .replace(
        'name = "ledger"\n',
        'name = "ledger"\nadmin_url = "http://ledger.internal:9000"\nfaults = ["dependency", "timeouts"]\n',
    )
    .replace(
        'via = "ledger_dependency_errors"\n',
        'via = "ledger_dependency_errors"\ntarget = "ledger"\nfault = "timeouts"\n',
    )
)


def _catalog_file(tmp_path, text):
    path = tmp_path / "catalog.toml"
    path.write_text(textwrap.dedent(text))
    return str(path)


def _settings(tmp_path, catalog_text=None, **overrides):
    if catalog_text is not None:
        overrides["catalog_path"] = _catalog_file(tmp_path, catalog_text)
    return Settings(
        db_path=str(tmp_path / "db.sqlite"), runbook_dir=str(tmp_path / "runbooks"), **overrides
    )


class FakeTelemetry:
    """Answers each catalog signal by name; signals not given read a healthy 0.0."""

    def __init__(self, settings):
        self.queries = {signal.query: signal.name for signal in settings.catalog.signals}
        self.answers: dict = {}

    def prometheus_query(self, query):
        reading = self.answers.get(self.queries.get(query), 0.0)
        if reading == "error":
            return {"value": None, "error": "HTTP error: down"}
        return {"value": reading}

    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=30):
        return []


def _engine(settings):
    store = Store(settings.db_path)
    telemetry = FakeTelemetry(settings)
    engine = IncidentEngine(settings, store, telemetry)
    engine._spawn_investigation = lambda incident_id: None
    return engine, store, telemetry


# ─── Default catalog ─────────────────────────────────────────────────────────


def test_default_catalog_is_the_demo(tmp_path):
    settings = _settings(tmp_path)
    assert rules_for(settings) == RULES
    assert settings.catalog.remediation_targets == {
        "checkout": settings.checkout_url,
        "inventory": settings.inventory_url,
    }


# ─── Loading and validation ──────────────────────────────────────────────────


def test_example_catalog_loads(tmp_path):
    settings = _settings(tmp_path, catalog_path=str(EXAMPLE))
    catalog = settings.catalog
    assert [service.name for service in catalog.services] == ["payments", "ledger"]
    assert [rule.name for rule in rules_for(settings)] == [
        "payments_error_rate",
        "payments_p95_latency",
        "ledger_dependency_errors",
        "payments_down",
    ]
    # No service has an admin API, so nothing may be executed automatically.
    assert catalog.remediation_targets == {}
    assert settings.remediation_allowed_actions == frozenset()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            (
                'service = "payments"\ncause = "service:payments"',
                'service = "billing"\ncause = "service:payments"',
            ),
            "unknown service 'billing'",
        ),
        (
            ('cause = "dependency:ledger"\nquery', 'cause = "dependency:nope"\nquery'),
            "unknown cause 'dependency:nope'",
        ),
        (
            ('liveness = "payments_down"', 'liveness = "missing_signal"'),
            "unknown liveness signal 'missing_signal'",
        ),
        (
            ('via = "ledger_dependency_errors"', 'via = "missing_signal"'),
            "unknown signal 'missing_signal'",
        ),
        (
            (
                'severity = "high"',
                'severity = "urgent"',
            ),
            "severity",
        ),
        (
            ('[[causes]]\nkey = "service:payments"', '[[causes]]\nkey = "telemetry:blind"'),
            "reserved",
        ),
    ],
)
def test_invalid_catalog_fails_startup_with_a_clear_message(tmp_path, change, message):
    old, new = change
    text = EXAMPLE.read_text()
    assert old in text
    with pytest.raises(SettingsError, match="AEGIS_CATALOG_PATH") as caught:
        _settings(tmp_path, catalog_text=text.replace(old, new, 1))
    assert message in str(caught.value)


def test_duplicate_signal_names_are_rejected(tmp_path):
    text = EXAMPLE.read_text().replace(
        'name = "payments_p95_latency"', 'name = "payments_error_rate"'
    )
    with pytest.raises(SettingsError, match="duplicate signal 'payments_error_rate'"):
        _settings(tmp_path, catalog_text=text)


def test_fault_must_belong_to_the_target_service(tmp_path):
    text = REMEDIABLE.replace('fault = "timeouts"', 'fault = "cpu"')
    with pytest.raises(SettingsError, match="fault 'cpu' is not one of ledger's faults"):
        _settings(tmp_path, catalog_text=text)


def test_missing_or_malformed_catalog_file_fails_startup(tmp_path):
    with pytest.raises(SettingsError, match="AEGIS_CATALOG_PATH"):
        _settings(tmp_path, catalog_path=str(tmp_path / "absent.toml"))
    with pytest.raises(SettingsError, match="not valid TOML"):
        _settings(tmp_path, catalog_text="[[services]\nname = ")


def test_admin_url_must_be_http(tmp_path):
    text = REMEDIABLE.replace("http://ledger.internal:9000", "file:///etc/passwd")
    with pytest.raises(SettingsError, match="admin_url"):
        _settings(tmp_path, catalog_text=text)


def test_allowlist_defaults_to_every_remediable_catalog_service(tmp_path):
    settings = _settings(tmp_path, catalog_text=REMEDIABLE)
    assert settings.remediation_allowed_actions == {
        ("ledger", "clear_fault"),
        ("ledger", "scale_simulation"),
    }


def test_allowlist_rejects_targets_outside_the_catalog(tmp_path):
    with pytest.raises(SettingsError, match="'checkout:clear_fault'"):
        _settings(
            tmp_path,
            catalog_text=REMEDIABLE,
            remediation_allowed_actions_raw="checkout:clear_fault",
        )


# ─── Detection and correlation ───────────────────────────────────────────────


def test_custom_symptom_opens_an_incident_under_its_cause(tmp_path):
    settings = _settings(tmp_path, catalog_text=REMEDIABLE, detection_cycles=1)
    engine, _store, telemetry = _engine(settings)
    telemetry.answers = {"payments_error_rate": 0.4}

    fired = engine.run_once()

    assert [incident["root_cause_key"] for incident in fired] == ["service:payments"]
    assert fired[0]["title"] == "Payments error rate is elevated"


def test_custom_dependency_absorbs_its_symptoms(tmp_path):
    settings = _settings(tmp_path, catalog_text=REMEDIABLE, detection_cycles=1)
    engine, store, telemetry = _engine(settings)
    telemetry.answers = {"payments_error_rate": 0.4, "ledger_dependency_errors": 2.0}

    engine.run_once()

    roots = {incident["root_cause_key"] for incident in store.list_incidents(limit=10)}
    assert roots == {"dependency:ledger"}


def test_empty_reading_counts_as_unknown_until_liveness_confirms(tmp_path):
    settings = _settings(tmp_path, catalog_text=REMEDIABLE, detection_cycles=1, blind_seconds=0)
    engine, _store, telemetry = _engine(settings)

    telemetry.answers = {"payments_error_rate": None}
    engine.run_once()
    assert engine.signal_states["payments_error_rate"] == "ok"

    telemetry.answers = {"payments_error_rate": None, "payments_down": None}
    engine.run_once()
    assert engine.signal_states["payments_error_rate"] == "unavailable"


def test_service_with_signals_must_have_liveness(tmp_path):
    # Without it an empty reading could never be told apart from a dead job.
    text = EXAMPLE.read_text().replace('liveness = "payments_down"\n', "")
    with pytest.raises(SettingsError, match="'payments': owns signals, so it needs a liveness signal"):
        _settings(tmp_path, catalog_text=text)


# ─── Investigation ───────────────────────────────────────────────────────────


def test_investigation_uses_the_cause_runbook_and_proposes_its_fix(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    settings = _settings(tmp_path, catalog_text=REMEDIABLE, detection_cycles=1)
    engine, store, telemetry = _engine(settings)
    telemetry.answers = {"payments_error_rate": 0.4, "ledger_dependency_errors": 2.0}
    incident = engine.run_once()[0]

    result = AgentInvestigator(settings, store, telemetry).investigate(incident["id"])

    assert result["hypothesis"].startswith("Ledger is failing")
    assert result["confidence"] == "high"
    assert any(
        e["source"] == "runbook" and e["label"] == "ledger-dependency-failure"
        for e in result["evidence"]
    )
    assert result["recommendation"]["target"] == "ledger"
    assert result["recommendation"]["parameters"] == {"fault": "timeouts"}
    assert store.get_incident(incident["id"])["status"] == "recommendation_pending"


def test_cause_without_a_fix_is_advisory(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    settings = _settings(tmp_path, catalog_path=str(EXAMPLE), detection_cycles=1)
    engine, store, telemetry = _engine(settings)
    telemetry.answers = {"payments_error_rate": 0.4}
    incident = engine.run_once()[0]

    result = AgentInvestigator(settings, store, telemetry).investigate(incident["id"])

    assert result["recommendation"] is None
    assert any(e["label"] == "payments-high-error-rate" for e in result["evidence"])
    assert store.get_incident(incident["id"])["status"] == "open"


def test_metric_tool_offers_the_catalog_signals(tmp_path):
    settings = _settings(tmp_path, catalog_path=str(EXAMPLE))
    agent = AgentInvestigator(settings, Store(settings.db_path), FakeTelemetry(settings))
    schema = next(
        t for t in agent._tool_schemas() if t["function"]["name"] == "get_current_metrics"
    )
    assert set(schema["function"]["parameters"]["properties"]["metric"]["enum"]) == {
        "payments_error_rate",
        "payments_p95_latency",
        "ledger_dependency_errors",
    }


def test_down_liveness_signal_blocks_remediation(tmp_path):
    settings = _settings(tmp_path, catalog_path=str(EXAMPLE))
    incident = {
        "root_cause_key": "service:payments",
        "data": {"latest_evidence": {"rule": "payments_down"}},
    }
    reason = no_remediation_reason(incident, settings.catalog)
    assert reason is not None and reason.startswith("Payments is not answering metric scrapes")


# ─── Remediation ─────────────────────────────────────────────────────────────


def test_executor_follows_the_catalog(tmp_path):
    settings = _settings(tmp_path, catalog_text=REMEDIABLE)
    executor = RemediationExecutor(settings, Store(settings.db_path))
    try:
        assert executor.targets == {"ledger": "http://ledger.internal:9000"}
        ok = {"action": "clear_fault", "target": "ledger", "parameters": {"fault": "timeouts"}}
        assert executor.ensure_permitted(ok) == ("clear_fault", "ledger")
        for refused in (
            {"action": "clear_fault", "target": "checkout", "parameters": {"fault": "errors"}},
            {"action": "clear_fault", "target": "ledger", "parameters": {"fault": "cpu"}},
            {"action": "clear_fault", "target": "payments", "parameters": {"fault": "timeouts"}},
        ):
            with pytest.raises(RemediationError):
                executor.ensure_permitted(refused)
    finally:
        executor.close()


# ─── Telemetry ───────────────────────────────────────────────────────────────


def test_metric_snapshot_and_slo_follow_the_catalog(tmp_path):
    settings = _settings(tmp_path, catalog_path=str(EXAMPLE))
    telemetry = Telemetry(settings)
    seen = []
    telemetry.prometheus_query = lambda query: seen.append(query) or {"query": query, "value": 1.0}
    try:
        names = [snapshot.name for snapshot in telemetry.metric_snapshot()]
        assert names == ["payments_error_rate", "payments_p95_latency", "ledger_dependency_errors"]
        assert telemetry.slo_snapshot().name == "payments availability"
    finally:
        telemetry.close()


def test_catalog_without_slo_reports_none(tmp_path):
    text = EXAMPLE.read_text().split("# Optional availability SLO")[0]
    settings = _settings(tmp_path, catalog_text=text)
    telemetry = Telemetry(settings)
    try:
        assert telemetry.slo_snapshot() is None
    finally:
        telemetry.close()


def test_settings_replace_keeps_the_catalog(tmp_path):
    settings = _settings(tmp_path, catalog_path=str(EXAMPLE))
    assert dataclasses.replace(settings, poll_seconds=9).catalog == settings.catalog
