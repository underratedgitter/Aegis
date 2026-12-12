"""Signed webhook delivery and the incident events that trigger it."""

import hashlib
import hmac
import json
import threading
import time
from datetime import UTC, datetime

import httpx
from fastapi.testclient import TestClient
from prometheus_client import REGISTRY

from aegis import control_plane, notifications
from aegis.incidents import IncidentEngine
from aegis.models import VerificationState
from aegis.notifications import (
    DESTINATIONS,
    EVENT_ESCALATED,
    EVENT_OPENED,
    EVENT_RESOLVED,
    EVENT_TEST,
    WebhookNotifier,
    verify_signature,
)
from aegis.remediation import RemediationExecutor
from aegis.settings import Settings
from aegis.storage import Store


class RecordingNotifier:
    def __init__(self):
        self.events = []

    def notify(self, event, incident, **extra):
        self.events.append((event, incident["id"], extra))


def webhook_settings(**overrides):
    values = {
        "webhook_url": "https://hooks.example.test/aegis",
        "webhook_secret": "0123456789abcdef",
        "webhook_backoff_ms": 0,
    }
    values.update(overrides)
    return Settings(**values)


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def payload():
    return WebhookNotifier.build_payload(
        EVENT_OPENED,
        {
            "id": "inc-1",
            "title": "Checkout is failing",
            "severity": "high",
            "status": "open",
            "root_cause_key": "service:checkout",
            "first_seen": "2026-01-01T00:00:00+00:00",
            "resolved_at": None,
            "data": {"investigation": {"evidence": ["must not leave the process"]}},
        },
    )


def test_delivery_is_signed_and_carries_the_event_headers():
    captured = {}

    def handler(request):
        captured["request"] = request
        return httpx.Response(204)

    notifier = WebhookNotifier(webhook_settings(), client=mock_client(handler))

    assert notifier.deliver(payload()) is True

    request = captured["request"]
    timestamp = request.headers["X-Aegis-Timestamp"]
    expected = "sha256=" + hmac.new(
        b"0123456789abcdef",
        timestamp.encode() + b"." + request.content,
        hashlib.sha256,
    ).hexdigest()
    assert request.headers["X-Aegis-Signature"] == expected
    assert request.headers["X-Aegis-Event"] == EVENT_OPENED
    assert request.headers["X-Aegis-Delivery"]
    body = json.loads(request.content)
    assert body["incident"]["id"] == "inc-1"
    assert "data" not in body["incident"]
    notifier.close()


def test_transient_failures_are_retried_and_client_errors_are_not():
    calls = []

    def flaky(request):
        calls.append(request)
        return httpx.Response(503 if len(calls) == 1 else 204)

    notifier = WebhookNotifier(webhook_settings(), client=mock_client(flaky))
    assert notifier.deliver(payload()) is True
    assert len(calls) == 2
    notifier.close()

    rejected = []

    def bad_request(request):
        rejected.append(request)
        return httpx.Response(400)

    notifier = WebhookNotifier(webhook_settings(), client=mock_client(bad_request))
    assert notifier.deliver(payload()) is False
    assert len(rejected) == 1
    notifier.close()


def test_the_background_worker_delivers_queued_events():
    received = threading.Event()

    def handler(request):
        received.set()
        return httpx.Response(204)

    notifier = WebhookNotifier(webhook_settings(), client=mock_client(handler))
    notifier.start()
    notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})

    assert received.wait(2)
    notifier.stop()


class HangingWebhookClient:
    """Blocks every post to the generic webhook until released; answers anything else at once."""

    def __init__(self):
        self.release = threading.Event()
        self.posted: list[str] = []

    def post(self, url, content=None, headers=None):
        if "hooks.example.test" in url:
            self.release.wait(10)
            return httpx.Response(204)
        self.posted.append(url)
        return httpx.Response(200)

    def close(self):
        self.release.set()


def two_destination_settings(**overrides):
    return webhook_settings(slack_webhook_url="https://hooks.slack.test/services/example", **overrides)


def wait_for(condition, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.01)
    return condition()


def test_a_hung_destination_does_not_block_the_others():
    client = HangingWebhookClient()
    notifier = WebhookNotifier(two_destination_settings(), client=client)
    notifier.start()
    try:
        notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})

        assert wait_for(lambda: notifier.status()["destinations"]["slack"]["delivered"] == 1)
        destinations = notifier.status()["destinations"]
        assert destinations["webhook"]["delivered"] == 0
        assert destinations["webhook"]["failed"] == 0
    finally:
        client.release.set()
        notifier.stop()


def test_a_full_destination_queue_drops_only_that_destinations_jobs(monkeypatch):
    monkeypatch.setattr(notifications, "QUEUE_SIZE", 2)
    client = HangingWebhookClient()
    notifier = WebhookNotifier(two_destination_settings(), client=client)
    notifier.start()
    try:
        for index in range(8):
            notifier.notify(EVENT_OPENED, {"id": f"inc-{index}", "title": "Checkout is failing"})
            # Pace the burst so Slack's worker keeps up: only the hung webhook may overflow.
            assert wait_for(
                lambda expected=index + 1: notifier.status()["destinations"]["slack"]["delivered"] == expected
            )

        destinations = notifier.status()["destinations"]
        assert destinations["webhook"]["dropped"] >= 4
        assert destinations["slack"]["dropped"] == 0
        assert destinations["slack"]["delivered"] == 8
    finally:
        client.release.set()
        notifier.stop()


def test_stopping_with_a_hung_destination_waits_once_for_all_workers():
    client = HangingWebhookClient()
    notifier = WebhookNotifier(two_destination_settings(), client=client)
    notifier.start()
    notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})
    assert wait_for(lambda: notifier.status()["destinations"]["slack"]["delivered"] == 1)

    started = time.monotonic()
    notifier.stop(timeout=0.5)

    # One shared deadline, not one per worker.
    assert time.monotonic() - started < 1.5
    client.release.set()


def test_a_notifier_without_a_url_does_not_queue_or_send():
    notifier = WebhookNotifier(Settings(webhook_url="", webhook_secret=""))

    assert notifier.enabled is False
    notifier.notify(EVENT_OPENED, {"id": "inc-1"})
    assert notifier.status()["queue_depth"] == 0
    notifier.close()


def test_signature_verification_rejects_tampering_and_stale_timestamps():
    secret = "0123456789abcdef"
    timestamp = "1700000000"
    body = b'{"event":"incident.opened"}'
    signature = "sha256=" + hmac.new(
        secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()

    assert verify_signature(secret, timestamp, body, signature, now=1700000000)
    assert not verify_signature(secret, timestamp, body + b" ", signature, now=1700000000)
    assert not verify_signature(
        secret, timestamp, body, signature, tolerance_seconds=300, now=1700000400
    )
    assert not verify_signature("", timestamp, body, signature, now=1700000000)
    assert not verify_signature(secret, "soon", body, signature)


def test_signature_verification_rejects_a_non_ascii_signature_header_instead_of_raising():
    # HTTP servers hand header text to the receiver, so a forged value can hold any character.
    timestamp = "1700000000"

    assert not verify_signature(
        "0123456789abcdef", timestamp, b"{}", "sha256=caf\u00e9", now=1700000000
    )


def test_slack_payload_escapes_mentions_and_includes_resolution_context():
    incident = {
        "id": "inc-1",
        "title": "<!channel> checkout is failing",
        "severity": "high",
        "status": "resolved",
        "root_cause_key": "service:checkout",
        "resolved_at": "2026-01-01T00:00:00+00:00",
    }

    payload = WebhookNotifier.build_slack_payload(
        EVENT_RESOLVED, incident, resolution="manual", note="<@U123> fixed it"
    )

    text = payload["text"]
    assert "<!channel>" not in text
    assert "&lt;!channel&gt;" in text
    assert "&lt;@U123&gt;" in text
    assert "Resolution: manual" in text


def test_slack_delivery_uses_the_incoming_webhook_url_without_a_signature():
    captured = {}

    def handler(request):
        captured["request"] = request
        return httpx.Response(200)

    settings = Settings(
        slack_webhook_url="https://hooks.slack.test/services/example",
        webhook_backoff_ms=0,
    )
    notifier = WebhookNotifier(settings, client=mock_client(handler))
    payload = WebhookNotifier.build_slack_payload(
        EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing", "status": "open"}
    )

    assert notifier.deliver_job({"kind": "slack", "payload": payload}) is True

    request = captured["request"]
    assert str(request.url) == "https://hooks.slack.test/services/example"
    assert json.loads(request.content)["text"].startswith(":rotating_light:")
    assert "X-Aegis-Signature" not in request.headers
    notifier.close()


def test_pagerduty_trigger_and_resolve_share_a_dedup_key():
    captured = []

    def handler(request):
        captured.append(request)
        return httpx.Response(202)

    settings = Settings(
        pagerduty_routing_key="x" * 32,
        pagerduty_events_url="https://events.example.test/v2/enqueue",
        webhook_backoff_ms=0,
    )
    notifier = WebhookNotifier(settings, client=mock_client(handler))
    incident = {
        "id": "inc-1",
        "title": "Checkout is failing",
        "severity": "high",
        "status": "open",
        "root_cause_key": "service:checkout",
        "first_seen": "2026-01-01T00:00:00+00:00",
    }

    trigger = notifier.build_pagerduty_payload(EVENT_OPENED, incident)
    resolve = notifier.build_pagerduty_payload(EVENT_RESOLVED, incident)

    assert trigger["event_action"] == "trigger"
    assert trigger["dedup_key"] == resolve["dedup_key"] == "aegis-inc-1"
    assert trigger["payload"]["severity"] == "error"
    assert trigger["payload"]["source"] == "aegis"
    assert "data" not in trigger["payload"]["custom_details"]
    assert resolve["event_action"] == "resolve"
    assert notifier.deliver_job({"kind": "pagerduty", "payload": resolve}) is True
    assert str(captured[0].url) == "https://events.example.test/v2/enqueue"
    notifier.close()


def test_every_configured_destination_gets_a_job():
    settings = Settings(
        webhook_url="https://hooks.example.test/aegis",
        webhook_secret="0123456789abcdef",
        slack_webhook_url="https://hooks.slack.test/services/example",
        pagerduty_routing_key="x" * 32,
    )
    notifier = WebhookNotifier(settings)

    notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})

    assert notifier.status()["queue_depth"] == 3
    assert [d["queue_depth"] for d in notifier.status()["destinations"].values()] == [1, 1, 1, 0, 0, 0]
    notifier.close()


def delivery_count(destination, result):
    return REGISTRY.get_sample_value(
        "aegis_notification_deliveries_total",
        {"destination": destination, "result": result},
    ) or 0.0


def test_delivery_outcomes_are_counted_and_reported_without_credentials():
    before = delivery_count("slack", "delivered")
    settings = Settings(
        slack_webhook_url="https://hooks.slack.test/services/example",
        webhook_backoff_ms=0,
    )
    notifier = WebhookNotifier(
        settings, client=mock_client(lambda request: httpx.Response(200))
    )
    payload = WebhookNotifier.build_slack_payload(
        EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"}
    )

    assert notifier.deliver_job({"kind": "slack", "payload": payload}) is True

    status = notifier.status()
    assert status["destinations"]["slack"]["delivered"] == 1
    assert status["destinations"]["slack"]["configured"] is True
    assert status["destinations"]["webhook"]["configured"] is False
    assert delivery_count("slack", "delivered") == before + 1
    assert "hooks.slack.test" not in json.dumps(status)
    notifier.close()


def test_notification_status_endpoint_returns_destination_health():
    response = TestClient(control_plane.app).get("/api/notifications/status")

    assert response.status_code == 200
    assert set(response.json()["destinations"]) == set(DESTINATIONS)


def test_paused_destinations_are_skipped_until_resumed():
    settings = webhook_settings()
    notifier = WebhookNotifier(settings)

    notifier.set_paused("webhook", True)
    notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})
    assert notifier.status()["queue_depth"] == 0
    status = notifier.status()
    assert status["destinations"]["webhook"]["paused"] is True
    assert status["destinations"]["webhook"]["active"] is False

    notifier.set_paused("webhook", False)
    notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})
    assert notifier.status()["queue_depth"] == 1
    notifier.close()


def test_scheduled_pause_windows_are_per_destination(monkeypatch):
    settings = Settings(
        webhook_url="https://hooks.example.test/aegis",
        webhook_secret="0123456789abcdef",
        slack_webhook_url="https://hooks.slack.test/services/example",
        pagerduty_routing_key="x" * 32,
        webhook_pause_windows="22:00-07:00",
    )
    notifier = WebhookNotifier(settings)

    assert notifier._scheduled_pause(
        "webhook", datetime(2026, 1, 1, 23, 0, tzinfo=UTC)
    ) is True
    assert notifier._scheduled_pause(
        "webhook", datetime(2026, 1, 2, 6, 59, tzinfo=UTC)
    ) is True
    assert notifier._scheduled_pause(
        "webhook", datetime(2026, 1, 2, 7, 0, tzinfo=UTC)
    ) is False
    assert notifier._scheduled_pause(
        "slack", datetime(2026, 1, 1, 23, 0, tzinfo=UTC)
    ) is False
    assert notifier.pause_window_labels("webhook") == ["22:00-07:00"]
    assert notifier.pause_window_labels("slack") == []

    monkeypatch.setattr(
        notifier, "_scheduled_pause", lambda destination, now=None: destination == "webhook"
    )
    notifier.notify(EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"})
    assert notifier.status()["queue_depth"] == 2
    assert notifier.test("all") == ["slack", "pagerduty"]
    status = notifier.status()
    assert status["scheduled_pause"] is True
    assert status["destinations"]["webhook"]["scheduled_pause"] is True
    assert status["destinations"]["webhook"]["active"] is False
    assert status["destinations"]["slack"]["scheduled_pause"] is False
    assert status["destinations"]["slack"]["active"] is True
    notifier.close()


def test_next_window_change_reports_the_upcoming_boundary():
    settings = Settings(
        webhook_url="https://hooks.example.test/aegis",
        webhook_secret="0123456789abcdef",
        webhook_pause_windows="22:00-07:00",
    )
    notifier = WebhookNotifier(settings)

    # Inside a window the next change is its end; outside it, the next start.
    assert notifier._next_window_change(
        "webhook", datetime(2026, 1, 1, 23, 0, tzinfo=UTC)
    ) == datetime(2026, 1, 2, 7, 0, tzinfo=UTC)
    assert notifier._next_window_change(
        "webhook", datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    ) == datetime(2026, 1, 1, 22, 0, tzinfo=UTC)
    assert notifier._next_window_change(
        "slack", datetime(2026, 1, 1, 23, 0, tzinfo=UTC)
    ) is None

    status = notifier.status()
    assert status["destinations"]["webhook"]["pause_next_change"] is not None
    assert status["destinations"]["slack"]["pause_next_change"] is None
    assert status["next_pause_change"] == status["destinations"]["webhook"]["pause_next_change"]
    notifier.close()


def test_saved_quiet_windows_override_the_configured_ones():
    settings = Settings(
        webhook_url="https://hooks.example.test/aegis",
        webhook_secret="0123456789abcdef",
        webhook_pause_windows="22:00-07:00",
        notification_timezone="Europe/Berlin",
    )
    notifier = WebhookNotifier(settings)

    initial = notifier.status()
    assert initial["timezone"] == "Europe/Berlin"
    assert initial["destinations"]["webhook"]["pause_windows"] == ["22:00-07:00"]
    assert initial["destinations"]["webhook"]["pause_windows_source"] == "configured"

    notifier.set_pause_windows("webhook", "12:00-12:30")
    saved = notifier.status()["destinations"]["webhook"]
    assert saved["pause_windows"] == ["12:00-12:30"]
    assert saved["pause_windows_source"] == "saved"
    # 11:15 UTC is 12:15 in Berlin in January; 11:30 UTC is exactly the end.
    assert notifier._scheduled_pause(
        "webhook", datetime(2026, 1, 1, 11, 15, tzinfo=UTC)
    ) is True
    assert notifier._scheduled_pause(
        "webhook", datetime(2026, 1, 1, 11, 30, tzinfo=UTC)
    ) is False

    notifier.reset_pause_windows("webhook")
    restored = notifier.status()["destinations"]["webhook"]
    assert restored["pause_windows"] == ["22:00-07:00"]
    assert restored["pause_windows_source"] == "configured"
    notifier.close()


def test_windows_endpoint_saves_rejects_and_resets(monkeypatch):
    saved = []
    applied = []
    reset = []
    monkeypatch.setattr(
        control_plane.store,
        "set_notification_windows",
        lambda destination, windows: saved.append((destination, windows)),
    )
    monkeypatch.setattr(
        control_plane.notifier,
        "set_pause_windows",
        lambda destination, value: applied.append((destination, value)),
    )
    monkeypatch.setattr(
        control_plane.notifier,
        "reset_pause_windows",
        lambda destination: reset.append(destination),
    )
    client = TestClient(control_plane.app)

    response = client.post(
        "/api/notifications/slack/windows", json={"windows": "22:00-07:00"}
    )
    assert response.status_code == 200
    assert saved == [("slack", "22:00-07:00")]
    assert applied == [("slack", "22:00-07:00")]

    for invalid in ("7:00-08:00", "22:00-22:00", "22:00-07:00,"):
        assert (
            client.post(
                "/api/notifications/slack/windows", json={"windows": invalid}
            ).status_code
            == 422
        )
    assert client.post("/api/notifications/carrier-pigeon/windows", json={}).status_code == 404

    assert (
        client.post("/api/notifications/slack/windows", json={"reset": True}).status_code
        == 200
    )
    assert saved[-1] == ("slack", None)
    assert reset == ["slack"]


def test_persisted_quiet_windows_are_restored(monkeypatch):
    applied = []
    monkeypatch.setattr(control_plane.store, "notification_pauses", lambda: {})
    monkeypatch.setattr(
        control_plane.store,
        "notification_windows",
        lambda: {"slack": "22:00-07:00", "carrier-pigeon": "12:00-12:30"},
    )
    monkeypatch.setattr(
        control_plane.notifier,
        "set_pause_windows",
        lambda destination, value: applied.append((destination, value)),
    )

    control_plane._restore_notification_state()

    assert applied == [("slack", "22:00-07:00")]


def test_a_test_send_queues_only_active_destinations():
    settings = Settings(
        webhook_url="https://hooks.example.test/aegis",
        webhook_secret="0123456789abcdef",
        slack_webhook_url="https://hooks.slack.test/services/example",
        pagerduty_routing_key="x" * 32,
    )
    notifier = WebhookNotifier(settings)
    notifier.set_paused("slack", True)

    assert notifier.test("all") == ["webhook", "pagerduty"]

    webhook = notifier._queues["webhook"].get_nowait()
    pagerduty = notifier._queues["pagerduty"].get_nowait()
    assert webhook["payload"]["event"] == EVENT_TEST
    assert webhook["payload"]["incident"]["id"].startswith("test-")
    assert pagerduty["payload"]["event_action"] == "resolve"
    notifier.close()


def test_notification_test_endpoint_queues_and_audits(monkeypatch):
    monkeypatch.setattr(control_plane.notifier, "test", lambda destination: ["slack"])
    response = TestClient(control_plane.app).post(
        "/api/notifications/test", json={"destination": "all"}
    )

    assert response.status_code == 200
    assert response.json() == {"queued": ["slack"]}


def test_pause_and_resume_endpoints_control_one_destination(monkeypatch):
    calls = []
    persisted = []
    monkeypatch.setattr(control_plane.notifier, "is_configured", lambda destination: True)
    monkeypatch.setattr(
        control_plane.notifier,
        "set_paused",
        lambda destination, paused: calls.append((destination, paused)),
    )
    monkeypatch.setattr(
        control_plane.store,
        "set_notification_paused",
        lambda destination, paused: persisted.append((destination, paused)),
    )
    client = TestClient(control_plane.app)

    assert client.post("/api/notifications/slack/pause").status_code == 200
    assert client.post("/api/notifications/slack/resume").status_code == 200
    assert calls == [("slack", True), ("slack", False)]
    assert persisted == [("slack", True), ("slack", False)]
    assert client.post("/api/notifications/carrier-pigeon/pause").status_code == 404


def test_resume_all_resumes_every_configured_destination():
    settings = Settings(
        webhook_url="https://hooks.example.test/aegis",
        webhook_secret="0123456789abcdef",
        slack_webhook_url="https://hooks.slack.test/services/example",
        pagerduty_routing_key="x" * 32,
    )
    notifier = WebhookNotifier(settings)
    notifier.set_paused("webhook", True)
    notifier.set_paused("slack", True)

    assert notifier.resume_all() == ["webhook", "slack", "pagerduty"]
    status = notifier.status()
    assert all(item["active"] for item in status["destinations"].values() if item["configured"])
    assert not any(item["active"] for item in status["destinations"].values() if not item["configured"])
    notifier.close()


def test_resume_all_endpoint_persists_and_reports(monkeypatch):
    persisted = []
    monkeypatch.setattr(control_plane.notifier, "resume_all", lambda: ["slack", "pagerduty"])
    monkeypatch.setattr(
        control_plane.store,
        "set_notification_paused",
        lambda destination, paused: persisted.append((destination, paused)),
    )

    response = TestClient(control_plane.app).post("/api/notifications/resume-all")

    assert response.status_code == 200
    assert persisted == [("slack", False), ("pagerduty", False)]


def test_persisted_pauses_are_restored(monkeypatch):
    calls = []
    monkeypatch.setattr(
        control_plane.store,
        "notification_pauses",
        lambda: {"slack": True, "webhook": False},
    )
    monkeypatch.setattr(
        control_plane.notifier,
        "set_paused",
        lambda destination, paused: calls.append((destination, paused)),
    )

    control_plane._restore_notification_state()

    assert calls == [("slack", True), ("webhook", False)]


def test_delivery_history_callback_receives_the_outcome():
    records = []
    settings = Settings(
        slack_webhook_url="https://hooks.slack.test/services/example",
        webhook_backoff_ms=0,
    )
    notifier = WebhookNotifier(
        settings,
        client=mock_client(lambda request: httpx.Response(200)),
        history=lambda *args: records.append(args),
    )
    payload = WebhookNotifier.build_slack_payload(
        EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"}
    )

    assert notifier.deliver_job(
        {
            "kind": "slack",
            "event": EVENT_OPENED,
            "incident_id": "inc-1",
            "payload": payload,
        }
    ) is True

    assert records == [("slack", EVENT_OPENED, "delivered", "inc-1")]
    notifier.close()


def test_notification_history_endpoint_returns_recent_outcomes(monkeypatch):
    rows = [
        {
            "id": 2,
            "at": "2026-01-01T00:00:00+00:00",
            "destination": "slack",
            "event": EVENT_OPENED,
            "result": "delivered",
            "incident_id": "inc-1",
        }
    ]
    captured = {}

    def fake_history(
        limit, destination=None, result=None, since=None, until=None
    ):
        captured.update(
            limit=limit,
            destination=destination,
            result=result,
            since=since,
            until=until,
        )
        return rows

    monkeypatch.setattr(control_plane.store, "notification_deliveries", fake_history)

    response = TestClient(control_plane.app).get(
        "/api/notifications/history?limit=10&destination=slack&result=failed"
        "&since=2026-01-01&until=2026-01-31"
    )

    assert response.status_code == 200
    assert response.json() == {"deliveries": rows}
    assert captured == {
        "limit": 10,
        "destination": "slack",
        "result": "failed",
        "since": "2026-01-01",
        "until": "2026-01-31",
    }


def test_notification_history_csv_export(monkeypatch):
    rows = [
        {
            "id": 1,
            "at": "2026-01-01T00:00:00+00:00",
            "destination": "slack",
            "event": EVENT_OPENED,
            "result": "delivered",
            "incident_id": "inc-1",
        }
    ]
    monkeypatch.setattr(
        control_plane.store,
        "notification_deliveries",
        lambda *args, **kwargs: rows,
    )

    response = TestClient(control_plane.app).get(
        "/api/notifications/history/export?destination=slack"
    )

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/csv")
    assert "attachment" in response.headers["content-disposition"]
    assert response.text.splitlines() == [
        "id,at,destination,event,result,incident_id",
        f"1,2026-01-01T00:00:00+00:00,slack,{EVENT_OPENED},delivered,inc-1",
    ]


def test_clear_notification_history_endpoint(monkeypatch):
    monkeypatch.setattr(control_plane.store, "clear_notification_deliveries", lambda: 4)

    response = TestClient(control_plane.app).post("/api/notifications/history/clear")

    assert response.status_code == 200
    assert response.json() == {"cleared": 4}


def test_failed_deliveries_are_counted_in_metrics_and_status():
    before = delivery_count("slack", "failed")
    settings = Settings(
        slack_webhook_url="https://hooks.slack.test/services/example",
        webhook_backoff_ms=0,
    )
    notifier = WebhookNotifier(
        settings, client=mock_client(lambda request: httpx.Response(400))
    )
    payload = WebhookNotifier.build_slack_payload(
        EVENT_OPENED, {"id": "inc-1", "title": "Checkout is failing"}
    )

    assert notifier.deliver_job({"kind": "slack", "payload": payload}) is False

    status = notifier.status()
    assert status["destinations"]["slack"]["failed"] == 1
    assert status["destinations"]["slack"]["last_failure_at"] is not None
    assert delivery_count("slack", "failed") == before + 1
    notifier.close()


class FiringTelemetry:
    firing = True

    def prometheus_query(self, query):
        if not self.firing:
            return {"value": 0.0}
        if "dependency_errors_total" in query:
            return {"value": 1.0}
        if 'status=~"5.."' in query:
            return {"value": 0.4}
        if "histogram_quantile" in query:
            return {"value": 1.0}
        return {"value": 0.0}

    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=30):
        return []


def test_the_engine_notifies_when_an_incident_opens_and_resolves(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"),
        runbook_dir="runbooks",
        detection_cycles=1,
        resolution_cycles=1,
        reopen_cooldown_seconds=0,
        blind_seconds=0,
    )
    store = Store(settings.db_path)
    telemetry = FiringTelemetry()
    notifier = RecordingNotifier()
    engine = IncidentEngine(settings, store, telemetry, notifier=notifier)
    engine._investigate = lambda incident_id: None  # type: ignore[method-assign]

    engine.run_once()
    assert [event for event, _, _ in notifier.events] == [EVENT_OPENED]

    store.update_incident(store.list_incidents()[0]["id"], status="open")
    telemetry.firing = False
    engine.run_once()

    assert [event for event, _, _ in notifier.events] == [EVENT_OPENED, EVENT_RESOLVED]
    assert notifier.events[-1][2] == {"resolution": "automatic", "reason": "signals_cleared"}


def test_manual_resolution_notifies(monkeypatch):
    fake = RecordingNotifier()
    monkeypatch.setattr(control_plane, "notifier", fake)
    control_plane.store.upsert_incident(
        "inc-notify-manual", "Manual", "high", "service:notify-manual", {"value": 1}
    )
    client = TestClient(control_plane.app)

    response = client.post(
        "/api/incidents/inc-notify-manual/resolve",
        json={"approver": "demo-operator", "note": "fixed by hand"},
    )

    assert response.status_code == 200
    assert fake.events == [
        (
            EVENT_RESOLVED,
            "inc-notify-manual",
            {"resolution": "manual", "approver": "demo-operator", "note": "fixed by hand"},
        )
    ]


def test_an_escalation_notifies(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"),
        checkout_url="http://checkout",
        inventory_url="http://inventory",
        service_key="k",
        remediation_backoff_ms=0,
    )
    store = Store(settings.db_path)
    store.upsert_incident(
        "inc-notify-esc", "CPU stress", "high", "service:checkout:cpu", {"rule": "checkout_cpu_burn"}
    )
    store.merge_incident(
        "inc-notify-esc",
        {
            "remediation": {
                "idempotency_key": "key-1",
                "verification": {"state": "verifying", "window_seconds": 10},
            }
        },
        status="open",
    )
    notifier = RecordingNotifier()
    executor = RemediationExecutor(settings, store, notifier=notifier)

    executor._conclude(
        store.get_incident("inc-notify-esc"),
        "key-1",
        VerificationState.FAILED,
        [{"rule": "checkout_cpu_burn", "value": 1.0, "threshold": 0.5, "clear": False}],
    )

    assert notifier.events[0][0] == EVENT_ESCALATED
    assert notifier.events[0][2] == {
        "verification": "failed",
        "rules": ["checkout_cpu_burn"],
    }
    executor.close()
