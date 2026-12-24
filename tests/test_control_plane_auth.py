"""Tests that the bearer-token guard is actually enforced on state-changing routes."""

from pathlib import Path

import pytest
from approvals import reviewed
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.control_plane import app
from aegis.models import recommendation_revision
from aegis.settings import Settings

# (method, path) pairs that must require a key once one is configured.
PROTECTED_ROUTES = [
    ("post", "/api/incidents/inc-auth-1/investigate"),
    ("post", "/api/incidents/inc-auth-1/approve"),
    ("post", "/api/incidents/inc-auth-1/execute"),
    ("post", "/api/incidents/inc-auth-1/resolve"),
    ("post", "/api/incidents/batch/approve"),
    ("post", "/api/chaos"),
    ("post", "/api/engine/run-once"),
    ("post", "/api/notifications/test"),
    ("post", "/api/notifications/resume-all"),
    ("post", "/api/notifications/history/clear"),
    ("post", "/api/notifications/webhook/pause"),
    ("post", "/api/notifications/webhook/resume"),
    ("post", "/api/notifications/webhook/windows"),
    ("get", "/api/audit"),
]

# Reads of incident, log, metric and notification data need the key too once one is set:
# they expose a customer's telemetry and incident history.
PROTECTED_READS = [
    ("get", "/api/incidents"),
    ("get", "/api/incidents/export"),
    ("get", "/api/incidents/inc-auth-1"),
    ("get", "/api/incidents/inc-auth-1/postmortem"),
    ("get", "/api/logs"),
    ("get", "/api/runbooks"),
    ("get", "/api/overview"),
    ("get", "/api/engine/status"),
    ("get", "/api/notifications/status"),
    ("get", "/api/notifications/history"),
    ("get", "/api/notifications/history/export"),
]

# Probes, the self-metrics scrape and the UI shell stay open: they carry no incident data.
PUBLIC_ROUTES = [
    ("get", "/healthz"),
    ("get", "/readyz"),
    ("get", "/metrics"),
    ("get", "/"),
]


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture(autouse=True)
def _fresh_lockout_state():
    """Failed attempts from one test must not lock out the next."""
    control_plane._auth_failures.reset()
    yield
    control_plane._auth_failures.reset()


@pytest.fixture
def with_api_key(monkeypatch):
    """Configure a key the way AEGIS_API_KEY would at startup."""
    monkeypatch.setattr(control_plane, "API_KEY", "test-key")
    return "test-key"


def _call(client, method, path, headers=None):
    """GET has no request body; only POST routes take one."""
    if method == "get":
        return client.get(path, headers=headers)
    return client.post(path, json={}, headers=headers)


class TestAuthNotConfigured:
    def test_read_only_routes_stay_public(self, client, monkeypatch):
        """The dashboard still renders without a key."""
        monkeypatch.setattr(control_plane, "API_KEY", "")
        assert client.get("/api/incidents").status_code == 200

    def test_fault_injection_is_disabled(self, client, monkeypatch):
        """Fault injection must fail closed when no admin key exists."""
        monkeypatch.setattr(control_plane, "API_KEY", "")
        response = client.post(
            "/api/chaos",
            json={"service": "checkout", "fault": "latency"},
        )
        assert response.status_code == 503
        assert "AEGIS_API_KEY" in response.json()["detail"]


class TestAuthEnforced:
    @pytest.mark.parametrize("method,path", PROTECTED_ROUTES)
    def test_missing_key_is_rejected(self, client, with_api_key, method, path):
        assert _call(client, method, path).status_code == 401

    @pytest.mark.parametrize("method,path", PROTECTED_ROUTES)
    def test_wrong_key_is_rejected(self, client, with_api_key, method, path):
        response = _call(client, method, path, headers={"Authorization": "Bearer wrong"})
        assert response.status_code == 401

    def test_malformed_header_is_rejected(self, client, with_api_key):
        response = client.post(
            "/api/engine/run-once", headers={"Authorization": "test-key"}
        )
        assert response.status_code == 401

    def test_correct_key_is_accepted(self, client, with_api_key):
        response = client.post(
            "/api/engine/run-once", headers={"Authorization": f"Bearer {with_api_key}"}
        )
        assert response.status_code == 200

    def test_the_service_key_is_not_a_control_plane_credential(
        self, client, with_api_key, monkeypatch
    ):
        monkeypatch.setattr(control_plane, "SERVICE_KEY", "service-key")
        headers = {"Authorization": "Bearer service-key"}

        assert client.get("/api/incidents", headers=headers).status_code == 401
        assert client.post("/api/engine/run-once", headers=headers).status_code == 401

    @pytest.mark.parametrize("method,path", PROTECTED_READS)
    def test_reads_need_the_key(self, client, with_api_key, method, path):
        assert _call(client, method, path).status_code == 401

    def test_every_api_route_is_guarded(self):
        unguarded = [
            (sorted(route.methods), route.path)
            for route in app.routes
            if isinstance(route, APIRoute)
            and route.path.startswith("/api/")
            and not any(d.call is control_plane.verify_api_key for d in route.dependant.dependencies)
        ]
        assert unguarded == []

    def test_reads_work_with_the_key(self, client, with_api_key):
        headers = {"Authorization": f"Bearer {with_api_key}"}
        for path in ("/api/incidents", "/api/logs", "/api/runbooks", "/api/incidents/export"):
            assert client.get(path, headers=headers).status_code == 200, path

    @pytest.mark.parametrize("method,path", PUBLIC_ROUTES)
    def test_probes_and_ui_shell_stay_public(self, client, with_api_key, method, path):
        assert _call(client, method, path).status_code != 401


class TestBatchApproveRouting:
    def test_batch_approve_is_not_shadowed_by_incident_id_route(self, client, with_api_key):
        """/batch/approve must not be captured as incident_id="batch" (404)."""
        recommendation = {
            "action": "clear_fault",
            "target": "checkout",
            "parameters": {"fault": "latency"},
        }
        incident, _ = control_plane.store.upsert_incident(
            "inc-batch-1", "Batch", "high", "service:batch", {"rule": "r"}
        )
        control_plane.store.update_incident(
            incident["id"],
            status="recommendation_pending",
            data={**incident["data"], "recommendation": recommendation},
        )

        response = client.post(
            "/api/incidents/batch/approve",
            json={
                "approver": "tester",
                "incidents": [
                    {
                        "id": incident["id"],
                        "recommendation_revision": recommendation_revision(reviewed(recommendation)),
                    }
                ],
            },
            headers={"Authorization": f"Bearer {with_api_key}"},
        )

        assert response.status_code != 404
        assert response.status_code == 200
        assert "inc-batch-1" in response.json()["approved"]
        assert control_plane.store.get_incident("inc-batch-1")["status"] == "approved"


class TestWebUiSendsKey:
    """The UI has no JS test harness, so check the shipped script statically."""

    APP_JS = (Path(control_plane.__file__).parent / "static" / "app.js").read_text()

    def test_write_calls_send_bearer_header(self):
        assert "Authorization = `Bearer ${key}`" in self.APP_JS
        # Every POST is built by postOptions, which attaches the header, and every write in the
        # UI goes through the single post() helper that uses it.
        assert self.APP_JS.count('method: "POST"') == 1
        assert self.APP_JS.count("getJson(url, postOptions(body))") >= 1
        assert self.APP_JS.count("await post(") >= 4
        # The protected audit GET carries the header too.
        assert "headers: authHeaders()" in self.APP_JS

    def test_reads_and_downloads_send_the_key(self):
        # getJson attaches the key when the caller passes no options of its own.
        assert (
            "fetch(url, options ?? {headers: authHeaders(), signal: AbortSignal.timeout(READ_TIMEOUT_MS)})"
            in self.APP_JS
        )
        # Links to protected downloads are fetched with the key instead of navigated to.
        assert 'data-action="download"' in self.APP_JS
        assert "async function download(" in self.APP_JS
        assert "export?format=${format}`, {headers: authHeaders()})" in self.APP_JS

    def test_a_rejected_key_is_dropped_so_polling_cannot_lock_the_tab_out(self):
        assert 'storageSet("aegis-api-key", "")' in self.APP_JS

    def test_key_is_kept_out_of_urls_and_persistent_storage(self):
        assert "localStorage" not in self.APP_JS
        assert "sessionStorage" in self.APP_JS


class TestNonAsciiToken:
    def test_non_ascii_bearer_token_is_rejected_with_401(self, client, with_api_key):
        """compare_digest raises TypeError on non-ASCII str; that must not become a 500."""
        response = client.get(
            "/api/audit", headers={"Authorization": "Bearer caf\u00e9".encode("latin-1")}
        )
        assert response.status_code == 401


class TestWebUiHandlesExecutingStatus:
    """The UI has no JS test harness, so check the shipped assets statically."""

    STATIC = Path(control_plane.__file__).parent / "static"

    def test_status_filter_offers_executing(self):
        assert '<option value="executing">' in (self.STATIC / "index.html").read_text()

    def test_executing_status_is_styled(self):
        assert ".status-executing" in (self.STATIC / "styles.css").read_text()

    def test_action_buttons_are_only_offered_in_their_own_status(self):
        app_js = (self.STATIC / "app.js").read_text()
        # Buttons are delegated (data-action), not inline handlers, and gated on status.
        assert 'const pending = incident.status === "recommendation_pending"' in app_js
        assert 'const approved = incident.status === "approved"' in app_js
        assert 'pending && can("approve") ? actionButton("approve"' in app_js
        assert 'approved && can("execute") ? actionButton("execute"' in app_js


class TestMetricsToken:
    """/metrics is open by default; AEGIS_METRICS_TOKEN makes it require its own bearer token."""

    TOKEN = "scrape-credential-0123456789"

    def test_metrics_stay_open_when_no_token_is_configured(self, client):
        assert control_plane.METRICS_TOKEN == ""
        assert client.get("/metrics").status_code == 200

    def test_the_setting_reads_the_environment_and_stays_out_of_repr(self, monkeypatch):
        monkeypatch.setenv("AEGIS_METRICS_TOKEN", self.TOKEN)

        settings = Settings()

        assert settings.metrics_token == self.TOKEN
        assert self.TOKEN not in repr(settings)

    def test_a_configured_token_is_required(self, client, monkeypatch):
        monkeypatch.setattr(control_plane, "METRICS_TOKEN", self.TOKEN)

        missing = client.get("/metrics")
        wrong = client.get("/metrics", headers={"Authorization": "Bearer nope"})
        right = client.get("/metrics", headers={"Authorization": f"Bearer {self.TOKEN}"})

        assert missing.status_code == 401
        assert missing.headers["WWW-Authenticate"] == "Bearer"
        assert wrong.status_code == 401
        assert right.status_code == 200
        assert "aegis_engine_up" in right.text

    def test_the_api_key_does_not_open_metrics_and_the_token_does_not_open_the_api(
        self, client, with_api_key, monkeypatch
    ):
        monkeypatch.setattr(control_plane, "METRICS_TOKEN", self.TOKEN)

        by_api_key = client.get("/metrics", headers={"Authorization": f"Bearer {with_api_key}"})
        by_scrape_token = client.get(
            "/api/incidents", headers={"Authorization": f"Bearer {self.TOKEN}"}
        )

        assert by_api_key.status_code == 401
        assert by_scrape_token.status_code == 401

    def test_repeated_wrong_tokens_lock_the_client_out(self, client, monkeypatch):
        monkeypatch.setattr(control_plane, "METRICS_TOKEN", self.TOKEN)
        for _ in range(control_plane.settings.auth_fail_max):
            assert client.get("/metrics", headers={"Authorization": "Bearer nope"}).status_code == 401

        locked = client.get("/metrics", headers={"Authorization": f"Bearer {self.TOKEN}"})

        assert locked.status_code == 429
        assert "Retry-After" in locked.headers
