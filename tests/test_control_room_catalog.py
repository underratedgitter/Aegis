"""The control room follows the service catalog: its services, its SLO and its mode."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.settings import Settings
from aegis.telemetry import Telemetry

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "payments-catalog.toml"
APP_JS = (Path(control_plane.__file__).parent / "static" / "app.js").read_text()
INDEX = (Path(control_plane.__file__).parent / "static" / "index.html").read_text()


@pytest.fixture
def client():
    return TestClient(control_plane.app)


@pytest.fixture
def payments(tmp_path, monkeypatch):
    """Point the running control plane at the example payments catalog."""
    path = tmp_path / "catalog.toml"
    path.write_text(EXAMPLE.read_text())
    settings = Settings(db_path=str(tmp_path / "db"), catalog_path=str(path))
    monkeypatch.setattr(control_plane, "settings", settings)
    return settings


def test_catalog_endpoint_describes_the_demo(client):
    body = client.get("/api/catalog").json()
    assert body["demo"] is True
    assert [(s["name"], s["fixable"]) for s in body["services"]] == [("checkout", True), ("inventory", True)]
    assert body["slo"]["name"] == "checkout availability"


def test_catalog_endpoint_describes_a_customer_catalog(client, payments):
    body = client.get("/api/catalog").json()
    assert body["demo"] is False
    assert [(s["name"], s["fixable"]) for s in body["services"]] == [("payments", False), ("ledger", False)]
    assert body["slo"]["name"] == "payments availability"


def test_overview_reports_catalog_services_from_their_liveness_signal(client, payments, monkeypatch):
    status = control_plane.engine.status()
    monkeypatch.setattr(
        control_plane.engine, "status", lambda: status.model_copy(update={"signals": {"payments_down": "ok"}})
    )
    monkeypatch.setattr(control_plane.telemetry, "slo_snapshot", lambda: None)
    services = {s["name"]: s for s in client.get("/api/overview").json()["services"]}
    assert services["payments"]["available"] is True
    assert services["payments"]["detail"] == "answering metric scrapes"
    # ledger owns no signals: Aegis sees it only through the services that call it.
    assert services["ledger"]["available"] is None
    assert services["ledger"]["detail"] == "watched through the services that call it"


def test_overview_reports_a_down_catalog_service(client, payments, monkeypatch):
    status = control_plane.engine.status()
    monkeypatch.setattr(
        control_plane.engine, "status", lambda: status.model_copy(update={"signals": {"payments_down": "breaching"}})
    )
    monkeypatch.setattr(control_plane.telemetry, "slo_snapshot", lambda: None)
    services = {s["name"]: s for s in client.get("/api/overview").json()["services"]}
    assert services["payments"]["available"] is False
    assert services["payments"]["detail"] == "not answering metric scrapes"


def test_metric_snapshot_carries_each_signal_title_and_threshold(tmp_path):
    path = tmp_path / "catalog.toml"
    path.write_text(EXAMPLE.read_text())
    telemetry = Telemetry(Settings(db_path=str(tmp_path / "db"), catalog_path=str(path)))
    telemetry.prometheus_query = lambda query: {"query": query, "value": 0.01}
    try:
        snapshot = {m.name: m for m in telemetry.metric_snapshot()}
    finally:
        telemetry.close()
    assert snapshot["payments_error_rate"].title == "Payments error rate is elevated"
    assert snapshot["payments_error_rate"].threshold == 0.05
    assert snapshot["payments_error_rate"].direction == "gt"


class TestControlRoomFollowsTheCatalog:
    """The UI has no JS test harness, so check the shipped assets statically."""

    def test_loads_the_catalog(self):
        assert 'getJson("/api/catalog")' in APP_JS

    def test_chaos_lab_is_offered_only_in_demo_mode(self):
        assert 'data-route="chaos"' in INDEX
        assert "catalog.demo" in APP_JS

    def test_service_card_is_not_labelled_as_demo(self):
        assert "Demo services" not in INDEX
        assert 'id="kpi-services-sub"' in INDEX

    def test_unknown_metrics_use_the_signal_title_and_threshold(self):
        assert "metric.title" in APP_JS
        assert "metric.threshold" in APP_JS
        # A signal that fires when its value drops says so, and is coloured the right way round.
        assert 'metric.direction === "lt"' in APP_JS
        assert '"below" : "above"' in APP_JS

    def test_settings_say_the_key_guards_every_request(self):
        assert "Needed for approve, execute, investigate, chaos" not in INDEX

    def test_audit_trail_does_not_default_to_a_demo_name(self):
        assert '"demo-operator"' not in APP_JS
