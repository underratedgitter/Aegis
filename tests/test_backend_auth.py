"""Prometheus and Loki credentials: each backend gets its own, and none leak elsewhere."""

import base64

import httpx
import pytest

from aegis.settings import Settings, SettingsError
from aegis.telemetry import Telemetry


class RecordingClient:
    """Stands in for the HTTP client: records the headers of every request."""

    def __init__(self):
        self.requests: list[tuple[str, dict]] = []

    def get(self, url, params=None, headers=None, **_):
        self.requests.append((url, dict(headers or {})))
        request = httpx.Request("GET", url)
        if url.endswith("/api/v1/query"):
            return httpx.Response(200, json={"status": "success", "data": {"result": []}}, request=request)
        if url.endswith("/ready"):
            return httpx.Response(200, text="ready", request=request)
        return httpx.Response(200, json={"status": "success", "data": {"result": []}}, request=request)

    def close(self):
        pass

    def headers_for(self, suffix):
        return next(headers for url, headers in self.requests if url.endswith(suffix))


def _telemetry(tmp_path, monkeypatch, **overrides):
    settings = Settings(
        db_path=str(tmp_path / "db"),
        prometheus_url="https://prom.example.com",
        loki_url="https://loki.example.com",
        **overrides,
    )
    telemetry = Telemetry(settings)
    client = RecordingClient()
    monkeypatch.setattr(telemetry, "_client", client)
    return telemetry, client


def _basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def test_no_credentials_sends_no_auth_headers(tmp_path, monkeypatch):
    telemetry, client = _telemetry(tmp_path, monkeypatch)
    telemetry.prometheus_query("up")
    telemetry.loki_status()
    for _, headers in client.requests:
        assert "Authorization" not in headers
        assert "X-Scope-OrgID" not in headers


def test_prometheus_bearer_token(tmp_path, monkeypatch):
    telemetry, client = _telemetry(tmp_path, monkeypatch, prometheus_bearer_token="prom-token")
    telemetry.prometheus_query("up")
    telemetry.loki_status()
    assert client.headers_for("/api/v1/query")["Authorization"] == "Bearer prom-token"
    # Prometheus's token is never sent to Loki.
    assert "Authorization" not in client.headers_for("/ready")


def test_loki_basic_auth_and_tenant_on_every_loki_call(tmp_path, monkeypatch):
    telemetry, client = _telemetry(
        tmp_path, monkeypatch, loki_username="aegis", loki_password="s3cret", loki_tenant_id="team-a"
    )
    telemetry.loki_status()
    telemetry._loki_logs("payments", '{job="payments"}', 5)
    telemetry.prometheus_query("up")
    for suffix in ("/ready", "/loki/api/v1/query_range"):
        headers = client.headers_for(suffix)
        assert headers["Authorization"] == _basic("aegis", "s3cret")
        assert headers["X-Scope-OrgID"] == "team-a"
    prometheus = client.headers_for("/api/v1/query")
    assert "Authorization" not in prometheus and "X-Scope-OrgID" not in prometheus


def test_prometheus_basic_auth(tmp_path, monkeypatch):
    telemetry, client = _telemetry(tmp_path, monkeypatch, prometheus_username="u", prometheus_password="p")
    telemetry.prometheus_query("up")
    assert client.headers_for("/api/v1/query")["Authorization"] == _basic("u", "p")


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"prometheus_bearer_token": "t", "prometheus_username": "u", "prometheus_password": "p"}, "PROMETHEUS_BEARER_TOKEN or PROMETHEUS_USERNAME"),
        ({"loki_username": "u"}, "LOKI_USERNAME and LOKI_PASSWORD must be set together"),
        ({"loki_password": "p"}, "LOKI_USERNAME and LOKI_PASSWORD must be set together"),
        ({"loki_bearer_token": "bad\ntoken"}, "LOKI_BEARER_TOKEN must not contain control characters"),
        ({"prometheus_username": "a:b", "prometheus_password": "p"}, "PROMETHEUS_USERNAME must not contain"),
        ({"loki_tenant_id": "team a"}, "LOKI_TENANT_ID"),
    ],
)
def test_invalid_credentials_fail_startup(tmp_path, overrides, message):
    with pytest.raises(SettingsError, match=message):
        Settings(db_path=str(tmp_path / "db"), **overrides)


def test_secrets_never_appear_in_the_settings_repr(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "db"),
        api_key="api-secret-value",
        service_key="service-secret-value",
        prometheus_bearer_token="prom-secret-value",
        loki_username="aegis",
        loki_password="loki-secret-value",
    )
    text = repr(settings)
    for secret in (
        "api-secret-value",
        "service-secret-value",
        "prom-secret-value",
        "loki-secret-value",
    ):
        assert secret not in text
