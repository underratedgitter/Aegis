"""SLO burn-rate alerts: the generated recording rules, and how the engine and verification use them."""

import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from test_detection_scenarios import DEPENDENCY, ERRORS, GOOD, Replay

from aegis import slo_main
from aegis.catalog import CatalogError, load_catalog
from aegis.remediation import RemediationExecutor
from aegis.settings import Settings, SettingsError
from aegis.telemetry import Telemetry

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "observability/slo-rules.yml"
KUBERNETES_FILE = ROOT / "deploy/k8s/monitoring/base/slo-rules.yaml"
EXAMPLE = (ROOT / "examples/payments-catalog.toml").read_text()
ALERTING = EXAMPLE + 'service = "payments"\ncause = "service:payments"\n'
FAST, MEDIUM, SLOW = "slo_burn_1h", "slo_burn_6h", "slo_burn_3d"
PROMTOOL = shutil.which("promtool")


@pytest.fixture
def replay(tmp_path):
    return Replay(tmp_path, detection_cycles=5)


def _catalog(tmp_path, text):
    path = tmp_path / "catalog.toml"
    path.write_text(text)
    return str(path)


# ─── Generated rules ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(("arguments", "path"), [([], RULES_FILE), (["--kubernetes"], KUBERNETES_FILE)])
def test_the_checked_in_rules_are_what_the_catalog_generates(arguments, path, capsys):
    assert slo_main.main(arguments) == 0

    assert capsys.readouterr().out == path.read_text(), "run `make slo-rules`"


def test_compose_and_kubernetes_load_the_same_rules():
    prometheus = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["prometheus"]
    kustomization = yaml.safe_load((KUBERNETES_FILE.parent / "kustomization.yaml").read_text())
    resource = yaml.safe_load(KUBERNETES_FILE.read_text())

    assert "./observability/slo-rules.yml:/etc/prometheus/slo-rules.yml:ro" in prometheus["volumes"]
    assert "slo-rules.yaml" in kustomization["resources"]
    assert resource["kind"] == "PrometheusRule"
    assert resource["spec"] == yaml.safe_load(RULES_FILE.read_text())


def test_prometheus_keeps_enough_history_for_the_longest_window():
    prometheus = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["prometheus"]
    retention = next(re.search(r"retention\.time=(\d+)d", arg) for arg in prometheus["command"] if "retention" in arg)

    assert retention and int(retention[1]) > 3


def test_the_alerts_are_the_workbook_ones_and_read_only_recorded_series():
    recorded = {rule["record"] for rule in yaml.safe_load(RULES_FILE.read_text())["groups"][0]["rules"]}
    signals = {s.name: s for s in Settings(slo_target=0.99).catalog.signals if s.name.startswith("slo_burn_")}

    assert {name: (s.threshold, s.severity.value) for name, s in signals.items()} == {
        FAST: (14.4, "high"),
        MEDIUM: (6.0, "high"),
        SLOW: (1.0, "medium"),
    }
    windows = {name: set(re.findall(r"aegis:slo_error_ratio:(\w+)", s.query)) for name, s in signals.items()}
    assert windows == {FAST: {"1h", "5m"}, MEDIUM: {"6h", "30m"}, SLOW: {"3d", "6h"}}
    assert {f"aegis:slo_error_ratio:{w}" for pair in windows.values() for w in pair} == recorded
    assert all(s.query.endswith("/ 0.01") for s in signals.values())


@pytest.mark.skipif(PROMTOOL is None, reason="promtool is not installed")
def test_the_rules_compute_the_documented_ratios():
    result = subprocess.run(
        [str(PROMTOOL), "test", "rules", "tests/slo_rules_promtool.yml"],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


# ─── Catalog ─────────────────────────────────────────────────────────────────


def test_a_catalog_slo_with_a_cause_gets_the_alerts_and_its_own_rules(tmp_path, capsys):
    path = _catalog(tmp_path, ALERTING)

    signals = {s.name: s for s in load_catalog(path, 0.999).signals}
    assert signals[FAST].cause == "service:payments"
    assert signals[FAST].query.endswith("/ 0.001")

    assert slo_main.main([path]) == 0
    rules = yaml.safe_load(capsys.readouterr().out)["groups"][0]["rules"]
    assert all('job="payments"' in rule["expr"] and "$window" not in rule["expr"] for rule in rules)
    assert {rule["labels"]["slo"] for rule in rules} == {"payments availability"}


def test_an_slo_without_a_cause_raises_no_alerts(tmp_path, capsys):
    path = _catalog(tmp_path, EXAMPLE.replace("$window", "30m"))

    assert load_catalog(path).burn_alerts == {}
    assert slo_main.main([path]) == 1
    assert "no service and cause" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (EXAMPLE + 'service = "payments"\n', "need both service and cause"),
        (ALERTING.replace("$window", "30m"), "need \\$window in requests_query"),
        (ALERTING.replace('cause = "service:payments"\n', 'cause = "nope"\n').replace(
            'service = "payments"\ncause = "nope"\nrunbook', 'service = "payments"\ncause = "service:payments"\nrunbook'
        ), "unknown cause 'nope'"),
        (EXAMPLE.replace('name = "payments availability"\n', ""), "slo.name: Field required"),
    ],
)
def test_a_broken_slo_is_reported(tmp_path, text, message):
    with pytest.raises(CatalogError, match=message):
        load_catalog(_catalog(tmp_path, text))


def test_a_bad_target_is_reported_with_a_catalog_file(tmp_path):
    with pytest.raises(SettingsError, match="AEGIS_SLO_TARGET"):
        Settings(slo_target="high", catalog_path=_catalog(tmp_path, ALERTING))


def test_the_slo_card_queries_the_window_it_shows():
    telemetry = Telemetry(Settings(slo_window="1h"))
    queries = []
    telemetry.prometheus_query = lambda query: queries.append(query) or {"value": 1.0}
    try:
        assert telemetry.slo_snapshot().window == "1h"
    finally:
        telemetry.close()
    assert len(queries) == 2
    assert all("[1h]" in query for query in queries)


# ─── Engine ──────────────────────────────────────────────────────────────────


def test_a_burn_alert_opens_at_once_while_other_rules_still_wait(replay):
    replay.step(**{ERRORS: 0.6})
    assert replay.incidents() == []

    replay.step(**{FAST: 15.0})
    assert replay.statuses("service:checkout") == ["open"]


@pytest.mark.parametrize(("name", "at", "over"), [(FAST, 14.4, 14.5), (MEDIUM, 6.0, 6.1), (SLOW, 1.0, 1.1)])
def test_each_burn_alert_fires_only_above_its_rate(replay, name, at, over):
    replay.step(**{name: at})
    assert replay.incidents() == []

    replay.step(**{name: over})
    assert len(replay.incidents()) == 1


def test_a_burn_alert_that_outlasts_the_dependency_fault_stays_with_its_incident(replay):
    replay.play([{DEPENDENCY: 1.0, FAST: 20.0}] * 5)
    replay.play([{DEPENDENCY: 0.0, FAST: 20.0}] * 6)
    assert [i["root_cause_key"] for i in replay.incidents()] == ["dependency:inventory"]
    assert replay.statuses() == ["open"]

    replay.play([GOOD] * 2)
    assert replay.statuses() == ["resolved"]


@pytest.mark.parametrize("fault", [{}, {DEPENDENCY: 1.0}])
def test_a_burn_alert_left_over_from_a_resolved_incident_opens_nothing(tmp_path, fault):
    replay = Replay(tmp_path, reopen_cooldown_seconds=300)
    replay.play([{FAST: 20.0, **fault}] * 2)
    incident = replay.incidents()[0]
    now = datetime.now(UTC)
    replay.store.update_incident(incident["id"], status="resolved", resolved_at=now.isoformat())

    replay.play([{FAST: 20.0}] * 3)
    assert replay.statuses() == ["resolved"]

    # Past the 5-minute short window the errors must be new ones.
    replay.store.update_incident(incident["id"], resolved_at=(now - timedelta(seconds=301)).isoformat())
    replay.step(**{FAST: 20.0})
    assert replay.statuses() == ["resolved", "open"]


def test_rules_that_were_never_loaded_neither_blind_aegis_nor_block_resolution(tmp_path):
    replay = Replay(tmp_path, blind_seconds=60)
    missing = dict.fromkeys((FAST, MEDIUM, SLOW))

    replay.play([{ERRORS: 0.6, **missing}] * 2)
    replay.play([missing] * 20)

    assert replay.statuses() == ["resolved"]
    assert replay.engine.signal_states[FAST] == "unavailable"


def test_recorded_ratios_that_disappear_are_missing_data(tmp_path):
    replay = Replay(tmp_path, blind_seconds=60)
    replay.step(**{FAST: 20.0})

    replay.play([{FAST: None}] * 20)

    assert replay.statuses("service:checkout") == ["open"]
    assert replay.statuses("telemetry:blind") == ["open"]


# ─── Verification ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("live", "state"), [(0.0, "verified"), (0.6, "failed")])
@pytest.mark.parametrize("fired", [{FAST: 20.0}, {FAST: 20.0, ERRORS: 0.6}])
def test_a_fix_is_verified_on_live_signals_not_on_the_burn_window(tmp_path, live, state, fired):
    replay = Replay(tmp_path, resolution_cycles=1, remediation_verify_seconds=1, remediation_verify_interval=1)
    replay.play([fired] * 2)
    incident = replay.incidents()[0]
    replay.store.merge_incident(incident["id"], {"remediation": {"idempotency_key": "k"}})
    replay.answers = {FAST: 20.0, ERRORS: live}
    executor = RemediationExecutor(replay.config, replay.store, telemetry=replay)
    try:
        assert executor.verify(incident["id"]) == state
    finally:
        executor.close()
