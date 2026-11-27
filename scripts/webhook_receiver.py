#!/usr/bin/env python3
"""Receive and verify Aegis webhook deliveries locally.

Run from the repository root:

    AEGIS_WEBHOOK_SECRET=0123456789abcdef python3 scripts/webhook_receiver.py

The receiver prints each verified event and answers 200. A missing, stale, or
invalid signature is rejected with 401 before the body is trusted.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING

# Allow `python3 scripts/webhook_receiver.py` from a checkout without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from aegis.notifications import SIGNATURE_HEADER, TIMESTAMP_HEADER, verify_signature

if TYPE_CHECKING:
    from collections.abc import Callable

MAX_BODY_BYTES = 1_000_000


def make_handler(
    secret: str,
    tolerance_seconds: int,
    on_event: Callable[[dict], None] | None = None,
):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AegisWebhookReceiver/1.0"

        def do_POST(self) -> None:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                self._reply(411, {"error": "Content-Length is required"})
                return
            try:
                length = int(raw_length)
            except ValueError:
                self._reply(400, {"error": "invalid Content-Length"})
                return
            if length < 0 or length > MAX_BODY_BYTES:
                self._reply(413, {"error": "body too large"})
                return
            body = self.rfile.read(length)
            timestamp = self.headers.get(TIMESTAMP_HEADER, "")
            signature = self.headers.get(SIGNATURE_HEADER, "")
            if not verify_signature(
                secret,
                timestamp,
                body,
                signature,
                tolerance_seconds=tolerance_seconds,
            ):
                self._reply(401, {"error": "invalid or stale signature"})
                return
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                self._reply(400, {"error": "invalid JSON"})
                return
            if not isinstance(payload, dict):
                self._reply(400, {"error": "payload must be a JSON object"})
                return
            if on_event is not None:
                on_event(payload)
            incident = payload.get("incident") or {}
            print(
                json.dumps(
                    {
                        "received": payload.get("event"),
                        "delivery_id": payload.get("delivery_id"),
                        "incident": {
                            key: incident.get(key)
                            for key in ("id", "title", "severity", "status")
                        },
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            self._reply(200, {"ok": True, "event": payload.get("event")})

        def _reply(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Receive signed Aegis webhook events.")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9099, help="port (default: 9099)")
    parser.add_argument(
        "--secret",
        default=os.getenv("AEGIS_WEBHOOK_SECRET", ""),
        help="shared secret; defaults to AEGIS_WEBHOOK_SECRET",
    )
    parser.add_argument(
        "--tolerance-seconds",
        type=int,
        default=300,
        help="reject timestamps older or newer than this; 0 disables (default: 300)",
    )
    args = parser.parse_args()
    secret = args.secret.strip()
    if len(secret) < 16:
        parser.error("provide a secret of at least 16 characters (--secret or AEGIS_WEBHOOK_SECRET)")

    server = ThreadingHTTPServer(
        (args.host, args.port), make_handler(secret, args.tolerance_seconds)
    )
    print(
        f"Listening on http://{args.host}:{args.port}/ — "
        "send AEGIS_WEBHOOK_URL here and press Ctrl+C to stop",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
