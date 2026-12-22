"""Alert rules for Aegis itself: they parse, they reference metrics Aegis really exports,
and the Kubernetes PrometheusRule carries the same rules as the file Compose loads."""

import re
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.selfmetrics import ControlPlaneCollector
from aegis.storage import Store

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "observability/aegis-alerts.yml"
RULES = yaml.safe_load(RULES_FILE.read_text())
PROMETHEUS = yaml.safe_load((ROOT / "observability/prometheus.yml").read_text())
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
RULE_RESOURCE = yaml.safe_load((ROOT / "deploy/k8s/monitoring/base/prometheusrule.yaml").read_text())
MONITORING_BASE = yaml.safe_load((ROOT / "deploy/k8s/monitoring/base/kustomization.yaml").read_text())

DURATION = re.compile(r"^\d+(ms|s|m|h|d|w|y)$")
SEVERITIES = {"warning", "critical"}
# Exported by kube-state-metrics and the kubelet, not by Aegis.
KUBERNETES_PREFIXES = ("kube_", "kubelet_")


def _rules() -> list[dict]:
    return [rule for group in RULES["groups"] for rule in group["rules"]]


def _metric_names(expr: str) -> set[str]:
    return set(re.findall(r"\b((?:aegis|kube|kubelet)_[a-z_]+)\b", expr))


def test_every_rule_is_a_well_formed_alert():
    names = [rule["alert"] for rule in _rules()]

    assert names and len(names) == len(set(names))
    for group in RULES["groups"]:
        assert group["name"] and group["rules"]
    for rule in _rules():
        assert rule["alert"].startswith("Aegis"), rule
        assert rule["expr"].strip(), rule
        assert DURATION.match(rule["for"]), rule
        assert rule["labels"]["severity"] in SEVERITIES, rule
        assert rule["annotations"]["summary"] and rule["annotations"]["description"], rule


def test_the_rules_cover_the_ways_aegis_itself_fails():
    exprs = " ".join(rule["expr"] for rule in _rules())

    assert "aegis_engine_last_success_age_seconds" in exprs  # engine stalled
    assert "kube_pod_container_status_ready" in exprs  # readiness failing
    assert 'aegis_notification_deliveries_total{result="dropped"}' in exprs  # queue dropping
    assert "aegis_database_size_bytes" in exprs  # database size
    assert "kubelet_volume_stats_used_bytes" in exprs  # disk
    assert "kube_cronjob_status_last_successful_time" in exprs  # backup age


def test_kubernetes_alerts_stay_silent_where_their_metrics_do_not_exist():
    # absent() fires precisely when the series is missing, which is every Compose install.
    group = next(group for group in RULES["groups"] if group["name"] == "aegis-kubernetes")

    assert not [rule["alert"] for rule in group["rules"] if "absent(" in rule["expr"]]


def test_aegis_metrics_in_the_rules_are_really_exported():
    scraped = TestClient(control_plane.app).get("/metrics").text
    # A counter with no sample yet still declares its name in a TYPE line.
    exported = {line.split()[2] for line in scraped.splitlines() if line.startswith("# TYPE ")}
    used = {
        name for rule in _rules() for name in _metric_names(rule["expr"]) if name.startswith("aegis_")
    }

    assert used
    assert used <= exported, sorted(used - exported)


def test_the_database_size_is_exported(tmp_path):
    store = Store(str(tmp_path / "aegis.db"))

    class _Engine:
        def status(self):
            raise AssertionError("not needed")

    samples = {
        sample.name: sample.value
        for family in ControlPlaneCollector(store, _Engine())._store_metrics()
        for sample in family.samples
    }

    assert samples["aegis_database_size_bytes"] > 0


def test_non_aegis_metrics_are_the_kubernetes_ones_and_the_docs_say_so():
    docs = (ROOT / "docs/operations.md").read_text()
    foreign = {name for rule in _rules() for name in _metric_names(rule["expr"]) if not name.startswith("aegis_")}

    assert foreign and all(name.startswith(KUBERNETES_PREFIXES) for name in foreign)
    assert "kube-state-metrics" in docs
    assert "observability/aegis-alerts.yml" in docs


def test_compose_prometheus_loads_the_rules_file():
    prometheus = COMPOSE["services"]["prometheus"]

    assert PROMETHEUS["rule_files"] == ["/etc/prometheus/aegis-alerts.yml", "/etc/prometheus/slo-rules.yml"]
    assert "./observability/aegis-alerts.yml:/etc/prometheus/aegis-alerts.yml:ro" in prometheus["volumes"]


def test_the_prometheus_rule_carries_the_same_groups_as_the_file():
    assert RULE_RESOURCE["apiVersion"] == "monitoring.coreos.com/v1"
    assert RULE_RESOURCE["kind"] == "PrometheusRule"
    assert RULE_RESOURCE["spec"]["groups"] == RULES["groups"]
    # kube-prometheus-stack only selects rules carrying its release label, like the ServiceMonitor.
    assert RULE_RESOURCE["metadata"]["labels"]["release"] == "kube-prometheus-stack"
    assert "prometheusrule.yaml" in MONITORING_BASE["resources"]
