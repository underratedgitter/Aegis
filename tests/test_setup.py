"""The guided setup: read-only status of the connected stack, and a generated starter catalog."""

import tomllib
from itertools import pairwise

import pytest
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.catalog import Catalog
from aegis.models import TelemetryStatus
from aegis.setup import (
    LOKI_DOWN,
    PROMETHEUS_DOWN,
    SetupCatalogRequest,
    SetupService,
    build_catalog_toml,
)


@pytest.fixture
def client():
    return TestClient(control_plane.app)


def _service(name="payments", **overrides):
    return SetupService(name=name, **overrides)


def _up_series(*jobs):
    return {
        "query": "count by (job) (up)",
        "value": 1.0,
        "series": [{"metric": {"job": job}, "value": [0, "1"]} for job in jobs],
        "source": "prometheus",
    }


@pytest.fixture
def stack(monkeypatch):
    """A reachable Prometheus and Loki; the tests never open a socket."""
    queries = []

    def prometheus_query(query):
        queries.append(query)
        return _up_series("payments", "ledger")

    monkeypatch.setattr(control_plane.telemetry, "prometheus_query", prometheus_query)
    monkeypatch.setattr(
        control_plane.telemetry, "loki_status", lambda: TelemetryStatus(available=True, status_code=200)
    )
    return queries


class TestGeneratedCatalog:
    def test_it_is_a_valid_catalog_with_a_liveness_signal_per_service(self):
        text = build_catalog_toml([_service("payments"), _service("ledger-api")])
        catalog = Catalog.model_validate(tomllib.loads(text))
        assert [s.name for s in catalog.services] == ["payments", "ledger-api"]
        assert {s.name: s.liveness for s in catalog.services} == {
            "payments": "payments_down",
            "ledger-api": "ledger-api_down",
        }
        assert {s.name for s in catalog.signals} == {
            "payments_down",
            "payments_error_rate",
            "payments_p95_latency",
            "ledger-api_down",
            "ledger-api_error_rate",
            "ledger-api_p95_latency",
        }

    def test_thresholds_and_the_log_selector_come_from_the_request(self):
        text = build_catalog_toml([_service("payments", error_rate_threshold=0.2, p95_latency_seconds=2.5)])
        catalog = Catalog.model_validate(tomllib.loads(text))
        signals = {s.name: s for s in catalog.signals}
        assert signals["payments_error_rate"].threshold == 0.2
        assert signals["payments_p95_latency"].threshold == 2.5
        assert signals["payments_down"].threshold == 0.5
        assert catalog.services[0].logs == '{job="payments"}'
        assert all(s.direction == "gt" for s in catalog.signals)

    def test_every_signal_points_at_its_services_cause(self):
        catalog = Catalog.model_validate(tomllib.loads(build_catalog_toml([_service("a"), _service("b")])))
        assert {c.key for c in catalog.causes} == {"service:a", "service:b"}
        assert all(s.cause == f"service:{s.service}" for s in catalog.signals)

    def test_queries_select_only_the_services_own_job(self):
        catalog = Catalog.model_validate(tomllib.loads(build_catalog_toml([_service("payments")])))
        assert all('job="payments"' in s.query for s in catalog.signals)


class TestRequestValidation:
    @pytest.mark.parametrize(
        "name", ["", "Payments", "pay ments", '"; evil = "1', "pay\nments", "1payments", "a" * 64, "pay.ments"]
    )
    def test_a_name_that_could_break_the_toml_is_refused(self, name):
        with pytest.raises(ValueError):
            SetupService(name=name)

    @pytest.mark.parametrize("threshold", [0, -0.1, 1.01, float("nan"), float("inf")])
    def test_the_error_rate_is_a_share_of_requests(self, threshold):
        with pytest.raises(ValueError):
            SetupService(name="a", error_rate_threshold=threshold)

    @pytest.mark.parametrize("seconds", [0, -1, 3601, float("nan"), float("inf")])
    def test_the_latency_threshold_is_positive_and_bounded(self, seconds):
        with pytest.raises(ValueError):
            SetupService(name="a", p95_latency_seconds=seconds)

    def test_names_must_be_unique_and_at_least_one_is_needed(self):
        with pytest.raises(ValueError):
            SetupCatalogRequest(services=[_service("a"), _service("a")])
        with pytest.raises(ValueError):
            SetupCatalogRequest(services=[])

    def test_the_service_count_is_bounded(self):
        names = [f"s{i}" for i in range(51)]
        with pytest.raises(ValueError):
            SetupCatalogRequest(services=[_service(n) for n in names])
        assert SetupCatalogRequest(services=[_service(n) for n in names[:50]])

    def test_unknown_fields_are_refused(self):
        with pytest.raises(ValueError):
            SetupService(name="a", admin_url="http://internal.example")


class TestCatalogEndpoint:
    def test_it_returns_the_catalog_text_and_writes_nothing(self, client, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        response = client.post(
            "/api/setup/catalog",
            json={"services": [{"name": "payments", "error_rate_threshold": 0.1}]},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["services"] == 1
        Catalog.model_validate(tomllib.loads(body["catalog"]))
        assert list(tmp_path.iterdir()) == []

    def test_an_invalid_request_is_a_422(self, client):
        for body in (
            {"services": []},
            {"services": [{"name": 'x"\n[[signals]]'}]},
            {"services": [{"name": "a", "error_rate_threshold": 5}]},
            {"services": [{"name": "a"}, {"name": "a"}]},
            {},
        ):
            assert client.post("/api/setup/catalog", json=body).status_code == 422, body

    def test_it_needs_the_key_when_one_is_configured(self, client, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "test-key")
        body = {"services": [{"name": "a"}]}
        assert client.post("/api/setup/catalog", json=body).status_code == 401
        ok = client.post("/api/setup/catalog", json=body, headers={"Authorization": "Bearer test-key"})
        assert ok.status_code == 200


class TestStatusEndpoint:
    def test_it_reports_reachable_backends_and_the_jobs_prometheus_scrapes(self, client, stack):
        body = client.get("/api/setup/status").json()
        assert body["prometheus"] == {"reachable": True, "error": None, "jobs": ["ledger", "payments"]}
        assert body["loki"] == {"reachable": True, "error": None}
        assert stack == ["count by (job) (up)"]

    def test_an_unreachable_prometheus_is_not_reported_as_empty_and_healthy(self, client, monkeypatch):
        monkeypatch.setattr(
            control_plane.telemetry,
            "prometheus_query",
            lambda query: {"query": query, "value": None, "error": "HTTP error: ConnectError", "source": "prometheus"},
        )
        monkeypatch.setattr(
            control_plane.telemetry,
            "loki_status",
            lambda: TelemetryStatus(available=False, error="ConnectError"),
        )
        body = client.get("/api/setup/status").json()
        assert body["prometheus"] == {"reachable": False, "error": PROMETHEUS_DOWN, "jobs": []}
        assert body["loki"] == {"reachable": False, "error": LOKI_DOWN}

    def test_backend_error_text_is_never_echoed(self, client, monkeypatch):
        leak = "boom http://user:hunter2@internal.example:9090/api"
        monkeypatch.setattr(
            control_plane.telemetry,
            "prometheus_query",
            lambda query: {"query": query, "value": None, "error": leak, "source": "prometheus"},
        )
        monkeypatch.setattr(
            control_plane.telemetry, "loki_status", lambda: TelemetryStatus(available=False, error=leak)
        )
        text = client.get("/api/setup/status").text
        assert "hunter2" not in text
        assert "internal.example" not in text

    def test_a_loki_that_answers_not_ready_says_so(self, client, stack, monkeypatch):
        monkeypatch.setattr(
            control_plane.telemetry, "loki_status", lambda: TelemetryStatus(available=False, status_code=503)
        )
        assert client.get("/api/setup/status").json()["loki"] == {"reachable": False, "error": "HTTP 503"}

    def test_jobs_that_cannot_be_catalog_names_are_left_out(self, client, monkeypatch):
        monkeypatch.setattr(
            control_plane.telemetry,
            "prometheus_query",
            lambda query: _up_series("ok-job", "Bad Job", 'x"y', "", "node_exporter"),
        )
        monkeypatch.setattr(
            control_plane.telemetry, "loki_status", lambda: TelemetryStatus(available=True, status_code=200)
        )
        jobs = client.get("/api/setup/status").json()["prometheus"]["jobs"]
        assert jobs == ["node_exporter", "ok-job"]

    def test_the_job_list_is_bounded_and_sorted(self, client, monkeypatch):
        monkeypatch.setattr(
            control_plane.telemetry, "prometheus_query", lambda query: _up_series(*[f"j{i:03}" for i in range(300)])
        )
        monkeypatch.setattr(
            control_plane.telemetry, "loki_status", lambda: TelemetryStatus(available=True, status_code=200)
        )
        jobs = client.get("/api/setup/status").json()["prometheus"]["jobs"]
        assert len(jobs) == 100
        assert all(a < b for a, b in pairwise(jobs))

    def test_it_reports_the_catalog_the_key_and_the_configured_destinations(self, client, stack, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "")
        body = client.get("/api/setup/status").json()
        assert body["catalog"] == {"demo": True, "services": len(control_plane.settings.catalog.services)}
        assert body["api_key_set"] is False
        assert isinstance(body["notifications"], list)
        monkeypatch.setattr(control_plane, "API_KEY", "test-key")
        authed = client.get("/api/setup/status", headers={"Authorization": "Bearer test-key"}).json()
        assert authed["api_key_set"] is True

    def test_it_lists_only_configured_destinations(self, client, stack, monkeypatch):
        monkeypatch.setattr(
            control_plane.notifier,
            "status",
            lambda: {"destinations": {"slack": {"configured": True}, "email": {"configured": False}}},
        )
        assert client.get("/api/setup/status").json()["notifications"] == ["slack"]

    def test_it_never_returns_a_url_or_a_secret(self, client, stack, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "super-secret-key")
        text = client.get("/api/setup/status", headers={"Authorization": "Bearer super-secret-key"}).text
        assert "super-secret-key" not in text
        assert "://" not in text

    def test_it_needs_the_key_when_one_is_configured(self, client, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "test-key")
        assert client.get("/api/setup/status").status_code == 401
