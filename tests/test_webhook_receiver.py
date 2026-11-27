"""The local receiver verifies the same signature Aegis sends."""

import hashlib
import hmac
import importlib.util
import json
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

import httpx

from aegis.incidents import IncidentEngine
from aegis.notifications import EVENT_OPENED, SIGNATURE_HEADER, TIMESTAMP_HEADER, WebhookNotifier
from aegis.settings import Settings
from aegis.storage import Store

RECEIVER_PATH = Path(__file__).resolve().parent.parent / "scripts" / "webhook_receiver.py"


def load_receiver():
    spec = importlib.util.spec_from_file_location("webhook_receiver", RECEIVER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def signature(secret: str, timestamp: str, body: bytes) -> str:
    return "sha256=" + hmac.new(
        secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256
    ).hexdigest()


class FiringTelemetry:
    """Checkout symptoms with a failing inventory dependency, so the engine opens one incident."""

    def prometheus_query(self, query):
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


def test_a_real_engine_event_reaches_the_local_receiver(tmp_path):
    receiver = load_receiver()
    secret = "0123456789abcdef"
    received = []
    arrived = threading.Event()

    def on_event(payload):
        received.append(payload)
        arrived.set()

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0), receiver.make_handler(secret, 300, on_event)
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"),
        runbook_dir="runbooks",
        detection_cycles=1,
        resolution_cycles=1,
        blind_seconds=0,
        reopen_cooldown_seconds=0,
        webhook_url=f"http://127.0.0.1:{server.server_port}/aegis",
        webhook_secret=secret,
        webhook_backoff_ms=0,
    )
    store = Store(settings.db_path)
    notifier = WebhookNotifier(settings)
    engine = IncidentEngine(settings, store, FiringTelemetry(), notifier=notifier)
    engine._spawn_investigation = lambda incident_id: None  # type: ignore[method-assign]

    try:
        notifier.start()
        fired = engine.run_once()
        assert fired
        assert arrived.wait(3)
    finally:
        notifier.stop()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert received[0]["event"] == EVENT_OPENED
    assert received[0]["incident"]["id"] == fired[0]["id"]


def test_the_receiver_accepts_signed_events_and_rejects_tampered_or_stale_ones():
    receiver = load_receiver()
    secret = "0123456789abcdef"
    server = ThreadingHTTPServer(("127.0.0.1", 0), receiver.make_handler(secret, 300))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/"
    body = json.dumps(
        {
            "event": "incident.opened",
            "delivery_id": "delivery-1",
            "incident": {"id": "inc-1", "title": "Checkout is failing"},
        }
    ).encode()
    timestamp = str(int(time.time()))
    headers = {
        "Content-Type": "application/json",
        TIMESTAMP_HEADER: timestamp,
        SIGNATURE_HEADER: signature(secret, timestamp, body),
    }

    try:
        accepted = httpx.post(url, content=body, headers=headers)
        tampered = httpx.post(url, content=body + b" ", headers=headers)
        stale_timestamp = str(int(time.time()) - 1000)
        stale = httpx.post(
            url,
            content=body,
            headers={
                "Content-Type": "application/json",
                TIMESTAMP_HEADER: stale_timestamp,
                SIGNATURE_HEADER: signature(secret, stale_timestamp, body),
            },
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert accepted.status_code == 200
    assert tampered.status_code == 401
    assert stale.status_code == 401
