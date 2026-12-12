"""Signed webhook and chat notifications for incident lifecycle events."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import queue
import smtplib
import ssl
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta, tzinfo
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from typing import TYPE_CHECKING, Any
from urllib.parse import quote
from zoneinfo import ZoneInfoNotFoundError

import httpx

from aegis.errors import error_summary
from aegis.selfmetrics import NOTIFICATION_DELIVERIES
from aegis.settings import email_recipients, parse_pause_windows, resolve_timezone

if TYPE_CHECKING:
    from collections.abc import Callable

    from aegis.settings import Settings

logger = logging.getLogger(__name__)

EVENT_OPENED = "incident.opened"
EVENT_RESOLVED = "incident.resolved"
EVENT_ESCALATED = "incident.escalated"
EVENT_TEST = "notification.test"

SIGNATURE_HEADER = "X-Aegis-Signature"
TIMESTAMP_HEADER = "X-Aegis-Timestamp"
EVENT_HEADER = "X-Aegis-Event"
DELIVERY_HEADER = "X-Aegis-Delivery"

# Each destination has its own bounded queue and worker, so a receiver that stops reading
# fills only its own queue and cannot grow the process without limit or delay the others.
QUEUE_SIZE = 100
# Fields safe to send to an external receiver: no evidence history, logs, or approver notes.
INCIDENT_FIELDS = (
    "id",
    "title",
    "severity",
    "status",
    "root_cause_key",
    "first_seen",
    "resolved_at",
)
SLACK_ACTIONS = {
    EVENT_OPENED: "opened",
    EVENT_RESOLVED: "resolved",
    EVENT_ESCALATED: "escalated",
    EVENT_TEST: "test",
}
SLACK_ICONS = {
    EVENT_OPENED: ":rotating_light:",
    EVENT_RESOLVED: ":white_check_mark:",
    EVENT_ESCALATED: ":fire:",
    EVENT_TEST: ":test_tube:",
}
PAGERDUTY_SEVERITY = {
    "critical": "critical",
    "high": "error",
    "medium": "warning",
    "low": "info",
}
PAGERDUTY_DEDUP_MAX_CHARS = 255
OPSGENIE_ALIAS_MAX_CHARS = 512
PAGERDUTY_SUMMARY_MAX_CHARS = 1024
OPSGENIE_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P5"}
OPSGENIE_MESSAGE_MAX_CHARS = 130
OPSGENIE_DETAIL_MAX_CHARS = 500
TEAMS_TEXT_MAX_CHARS = 500
EMAIL_SUBJECT_MAX_CHARS = 200
DESTINATIONS = ("webhook", "slack", "pagerduty", "opsgenie", "teams", "email")
# Extra context a lifecycle event may carry; each destination renders the ones it shows.
EXTRA_FIELDS = ("resolution", "reason", "verification", "rules", "approver", "note", "reopened")


def _slack_escape(value: Any) -> str:
    """Escape Slack mrkdwn entities so incident text cannot inject a mention."""
    return str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _plain(value: Any, limit: int) -> str:
    """One line of text: whitespace collapsed (so no header or line injection), then cut."""
    return " ".join(str(value).split())[:limit]


def _teams_text(value: Any) -> str:
    """Plain text for an Adaptive Card: brackets and angle brackets would make links and tags."""
    return _plain(value, TEAMS_TEXT_MAX_CHARS).translate(
        {ord("["): "(", ord("]"): ")", ord("<"): "\u2039", ord(">"): "\u203a"}
    )


def _extra_lines(extra: dict[str, Any]) -> list[tuple[str, str]]:
    """Label and value for each extra field that is present, rules joined into one line."""
    lines = []
    for key in EXTRA_FIELDS:
        value = extra.get(key)
        if value is None or value is False or value == "":
            continue
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value)
        lines.append((key.capitalize(), "yes" if value is True else str(value)))
    return lines


def verify_signature(
    secret: str,
    timestamp: str,
    body: bytes,
    signature: str,
    *,
    tolerance_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Verify an Aegis webhook signature and, optionally, its freshness.

    ``body`` must be the exact bytes received. A timestamp more than
    ``tolerance_seconds`` away from now is rejected to limit replay; pass ``0``
    to disable the freshness check.
    """
    if not secret:
        return False
    try:
        sent_at = int(timestamp)
    except (TypeError, ValueError):
        return False
    if tolerance_seconds > 0:
        current = time.time() if now is None else now
        if abs(current - sent_at) > tolerance_seconds:
            return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        timestamp.encode("utf-8") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    # Compare bytes: compare_digest raises on a str that holds non-ASCII characters.
    return hmac.compare_digest(expected.encode(), signature.encode())


class WebhookNotifier:
    """Deliver incident events to a signed webhook, Slack, PagerDuty, Opsgenie, Teams, and/or email.

    Each destination delivers on its own bounded background thread, so a hung receiver
    delays only itself. The generic webhook
    carries an ``X-Aegis-Timestamp`` and an ``X-Aegis-Signature`` over
    ``<timestamp>.<body>``, so a receiver can reject replays and verify the
    payload with the shared secret. The other destinations use their own endpoint
    credentials and native payloads instead. Email goes through the SMTP relay in
    Settings; ``smtp_factory`` lets a test supply a fake connection.
    """

    def __init__(
        self,
        settings: Settings,
        client: httpx.Client | None = None,
        history: Callable[[str, str, str, str | None], None] | None = None,
        smtp_factory: Callable[[], smtplib.SMTP] | None = None,
    ):
        self.settings = settings
        self._history = history
        self.url = settings.webhook_url.strip()
        self.slack_url = settings.slack_webhook_url.strip()
        self.pagerduty_routing_key = settings.pagerduty_routing_key.strip()
        self.pagerduty_url = settings.pagerduty_events_url.strip()
        self.opsgenie_key = settings.opsgenie_api_key.strip()
        self.opsgenie_url = settings.opsgenie_url.strip().rstrip("/")
        self.teams_url = settings.teams_webhook_url.strip()
        self.smtp_host = settings.smtp_host.strip()
        self.email_from = settings.email_from.strip()
        self.email_to = email_recipients(settings.email_to)
        self._smtp_factory = smtp_factory or self._connect_smtp
        self._builders: dict[str, Callable[..., dict[str, Any]]] = {
            "webhook": self.build_payload,
            "slack": self.build_slack_payload,
            "pagerduty": self.build_pagerduty_payload,
            "opsgenie": self.build_opsgenie_payload,
            "teams": self.build_teams_payload,
            "email": self.build_email_payload,
        }
        self.timezone_name = settings.notification_timezone.strip() or "UTC"
        try:
            self._timezone: tzinfo = resolve_timezone(settings.notification_timezone)
        except (ZoneInfoNotFoundError, ValueError):
            # Settings refuses an unknown zone; a hand-built Settings gets UTC instead.
            logger.warning("Unknown notification timezone %r; using UTC", self.timezone_name)
            self.timezone_name = "UTC"
            self._timezone = UTC
        self.configured_pause_windows = {
            destination: settings.pause_windows_for(destination)
            for destination in DESTINATIONS
        }
        self.pause_windows = dict(self.configured_pause_windows)
        # Destinations whose windows were saved from Settings instead of the configuration.
        self.saved_windows: set[str] = set()
        self.secret = settings.webhook_secret.encode("utf-8")
        self.enabled = any(self._configured().values())
        self._client = client or httpx.Client(
            timeout=httpx.Timeout(
                float(settings.webhook_timeout_seconds),
                connect=min(2.0, float(settings.webhook_timeout_seconds)),
            )
        )
        self._queues: dict[str, queue.Queue[dict[str, Any] | None]] = {
            name: queue.Queue(maxsize=QUEUE_SIZE) for name in DESTINATIONS
        }
        self._threads: dict[str, threading.Thread] = {}
        self._stop = threading.Event()
        self._stats_lock = threading.Lock()
        self._paused: set[str] = set()
        self._stats: dict[str, dict[str, Any]] = {
            name: {
                "delivered": 0,
                "failed": 0,
                "dropped": 0,
                "last_success_at": None,
                "last_failure_at": None,
            }
            for name in DESTINATIONS
        }

    def start(self) -> None:
        """Start one delivery thread per configured destination; a disabled notifier has none."""
        if not self.enabled:
            return
        self._stop.clear()
        for name in DESTINATIONS:
            thread = self._threads.get(name)
            if not self.is_configured(name) or (thread is not None and thread.is_alive()):
                continue
            thread = threading.Thread(
                target=self._run, args=(name,), name=f"aegis-notify-{name}", daemon=True
            )
            self._threads[name] = thread
            thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Flush queued events for a bounded time, then close the HTTP client."""
        if not self._threads:
            self.close()
            return
        self._stop.set()
        for name in self._threads:
            try:
                self._queues[name].put_nowait(None)
            except queue.Full:
                logger.warning("Notification queue %s is full at shutdown; some events may not be delivered", name)
        deadline = time.monotonic() + timeout
        for name, thread in self._threads.items():
            thread.join(max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                logger.warning(
                    "Notification worker %s still delivering after %.0fs; shutting down anyway",
                    name,
                    timeout,
                )
        self._threads = {}
        self.close()

    def close(self) -> None:
        self._client.close()

    def _configured(self) -> dict[str, bool]:
        return {
            "webhook": bool(self.url),
            "slack": bool(self.slack_url),
            "pagerduty": bool(self.pagerduty_routing_key),
            "opsgenie": bool(self.opsgenie_key),
            "teams": bool(self.teams_url),
            "email": bool(self.smtp_host and self.email_from and self.email_to),
        }

    def is_configured(self, destination: str) -> bool:
        return self._configured().get(destination, False)

    def set_paused(self, destination: str, paused: bool) -> None:
        """Stop or resume new deliveries to one destination without restarting."""
        if destination not in DESTINATIONS:
            return
        with self._stats_lock:
            if paused:
                self._paused.add(destination)
            else:
                self._paused.discard(destination)

    def resume_all(self) -> list[str]:
        """Resume every configured destination and return the ones that changed."""
        resumed = []
        for destination in DESTINATIONS:
            if self.is_configured(destination):
                self.set_paused(destination, False)
                resumed.append(destination)
        return resumed

    def set_pause_windows(self, destination: str, value: str) -> None:
        """Replace one destination's daily windows with a validated HH:MM-HH:MM list."""
        if destination not in DESTINATIONS:
            return
        self.pause_windows[destination] = parse_pause_windows(value)
        self.saved_windows.add(destination)

    def reset_pause_windows(self, destination: str) -> None:
        """Drop saved windows and fall back to the configured value."""
        if destination not in DESTINATIONS:
            return
        self.pause_windows[destination] = self.configured_pause_windows[destination]
        self.saved_windows.discard(destination)

    def _scheduled_pause(self, destination: str, now: datetime | None = None) -> bool:
        """Whether the current minute, in the notification timezone, is inside a window."""
        windows = self.pause_windows.get(destination, ())
        if not windows:
            return False
        current = (now or datetime.now(UTC)).astimezone(self._timezone)
        minute = current.hour * 60 + current.minute
        for start, end in windows:
            if start < end:
                if start <= minute < end:
                    return True
            elif minute >= start or minute < end:
                return True
        return False

    def _next_window_change(
        self, destination: str, now: datetime | None = None
    ) -> datetime | None:
        """The next instant a destination's scheduled pause flips, in UTC."""
        windows = self.pause_windows.get(destination, ())
        if not windows:
            return None
        current = (now or datetime.now(UTC)).astimezone(self._timezone)
        elapsed = current.hour * 3600 + current.minute * 60 + current.second
        waits = []
        for start, end in windows:
            for boundary in (start * 60, end * 60):
                wait = boundary - elapsed
                waits.append(wait if wait > 0 else wait + 86400)
        return (current + timedelta(seconds=min(waits))).astimezone(UTC)

    def pause_window_labels(self, destination: str) -> list[str]:
        """Configured windows in HH:MM-HH:MM form, for status without credentials."""
        return [
            f"{start // 60:02d}:{start % 60:02d}-{end // 60:02d}:{end % 60:02d}"
            for start, end in self.pause_windows.get(destination, ())
        ]

    def _active(self, destination: str) -> bool:
        if not self.is_configured(destination) or self._scheduled_pause(destination):
            return False
        with self._stats_lock:
            return destination not in self._paused

    def test(self, destination: str = "all") -> list[str]:
        """Queue a synthetic test delivery to configured, unpaused destinations."""
        targets = DESTINATIONS if destination == "all" else (destination,)
        queued: list[str] = []
        for name in targets:
            if not self._active(name):
                continue
            payload = self._test_payload(name)
            incident = payload.get("incident")
            incident_id = (
                str(incident.get("id"))
                if isinstance(incident, dict) and incident.get("id")
                else None
            )
            job = {
                "kind": name,
                "event": EVENT_TEST,
                "incident_id": incident_id,
                "payload": payload,
            }
            try:
                self._queues[name].put_nowait(job)
            except queue.Full:
                self._record(name, "dropped", payload, EVENT_TEST, incident_id)
                continue
            queued.append(name)
        return queued

    def _test_payload(self, destination: str) -> dict[str, Any]:
        """A harmless synthetic incident; PagerDuty and Opsgenie receive a close, not an alert."""
        now = datetime.now(UTC).isoformat()
        incident = {
            "id": f"test-{uuid.uuid4().hex[:10]}",
            "title": "Aegis notification test",
            "severity": "low",
            "status": "test",
            "root_cause_key": "notification:test",
            "first_seen": now,
            "resolved_at": None,
        }
        return self._builders[destination](EVENT_TEST, incident)

    def notify(self, event: str, incident: dict[str, Any], **extra: Any) -> None:
        """Queue one event for every configured, unpaused destination; never blocks."""
        if not self.enabled:
            return
        incident_id = incident.get("id")
        jobs: list[dict[str, Any]] = [
            {
                "kind": name,
                "event": event,
                "incident_id": incident_id,
                "payload": self._builders[name](event, incident, **extra),
            }
            for name in DESTINATIONS
            if self._active(name)
        ]
        for job in jobs:
            kind = str(job["kind"])
            try:
                self._queues[kind].put_nowait(job)
            except queue.Full:
                self._record(kind, "dropped", job.get("payload"), event, incident_id)
                logger.warning(
                    "Notification queue for %s full; dropping %s for %s", kind, event, incident_id
                )

    @staticmethod
    def build_payload(event: str, incident: dict[str, Any], **extra: Any) -> dict[str, Any]:
        payload = {
            "event": event,
            "delivery_id": uuid.uuid4().hex,
            "occurred_at": datetime.now(UTC).isoformat(),
            "incident": {key: incident.get(key) for key in INCIDENT_FIELDS},
        }
        payload.update(extra)
        return payload

    @staticmethod
    def build_slack_payload(event: str, incident: dict[str, Any], **extra: Any) -> dict[str, Any]:
        """Build a Slack incoming-webhook message with mrkdwn escaping."""
        action = SLACK_ACTIONS.get(event, event)
        icon = SLACK_ICONS.get(event, ":information_source:")
        if event == EVENT_TEST:
            return {"text": f"{icon} *Aegis notification test* — Slack delivery is working."}
        lines = [
            f"{icon} *Aegis incident {action}*",
            f"*{_slack_escape(incident.get('title') or 'Incident')}*",
            f"Severity: {_slack_escape(incident.get('severity') or 'unknown')} · "
            f"Status: {_slack_escape(incident.get('status') or 'unknown')}",
            f"Root cause: `{_slack_escape(incident.get('root_cause_key') or 'unknown')}`",
        ]
        if extra.get("reopened"):
            lines.append("_Reopened within the cooldown window._")
        if extra.get("resolution"):
            lines.append(f"Resolution: {_slack_escape(extra['resolution'])}")
        if extra.get("reason"):
            lines.append(f"Reason: {_slack_escape(extra['reason'])}")
        if extra.get("verification"):
            lines.append(f"Verification: {_slack_escape(extra['verification'])}")
        if extra.get("rules"):
            rules = extra["rules"]
            rendered = (
                ", ".join(str(item) for item in rules)
                if isinstance(rules, (list, tuple))
                else str(rules)
            )
            lines.append(f"Rules: {_slack_escape(rendered)}")
        if extra.get("approver"):
            lines.append(f"Approver: {_slack_escape(extra['approver'])}")
        if extra.get("note"):
            lines.append(f"Note: {_slack_escape(extra['note'])}")
        if incident.get("resolved_at"):
            lines.append(f"Resolved at: {_slack_escape(incident['resolved_at'])}")
        return {"text": "\n".join(lines)}

    def build_pagerduty_payload(
        self, event: str, incident: dict[str, Any], **extra: Any
    ) -> dict[str, Any]:
        """Build a PagerDuty Events API v2 trigger or resolve event."""
        incident_id = str(incident.get("id") or "unknown")
        dedup_key = f"aegis-{incident_id}"[:PAGERDUTY_DEDUP_MAX_CHARS]
        if event in (EVENT_RESOLVED, EVENT_TEST):
            return {
                "routing_key": self.pagerduty_routing_key,
                "event_action": "resolve",
                "dedup_key": dedup_key,
            }
        summary = str(incident.get("title") or "Aegis incident")
        root = str(incident.get("root_cause_key") or "unknown")
        if event == EVENT_ESCALATED:
            summary = f"Remediation escalated: {summary}"
        summary = f"{summary} ({root})"[:PAGERDUTY_SUMMARY_MAX_CHARS]
        details = {
            key: incident.get(key) for key in INCIDENT_FIELDS if incident.get(key) is not None
        }
        for key in EXTRA_FIELDS:
            if extra.get(key) is not None:
                details[key] = extra[key]
        return {
            "routing_key": self.pagerduty_routing_key,
            "event_action": "trigger",
            "dedup_key": dedup_key,
            "payload": {
                "summary": summary,
                "source": "aegis",
                "severity": PAGERDUTY_SEVERITY.get(
                    str(incident.get("severity") or ""), "error"
                ),
                "timestamp": incident.get("last_seen")
                or incident.get("first_seen")
                or datetime.now(UTC).isoformat(),
                "component": root,
                "custom_details": details,
            },
        }

    def build_opsgenie_payload(
        self, event: str, incident: dict[str, Any], **extra: Any
    ) -> dict[str, Any]:
        """Build an Opsgenie alert: created when opened or escalated, closed when resolved or tested."""
        alias = f"aegis-{incident.get('id') or 'unknown'}"[:OPSGENIE_ALIAS_MAX_CHARS]
        if event in (EVENT_RESOLVED, EVENT_TEST):
            note = "Aegis notification test" if event == EVENT_TEST else "Resolved in Aegis"
            if extra.get("resolution"):
                note = f"{note} ({_plain(extra['resolution'], OPSGENIE_DETAIL_MAX_CHARS)})"
            return {
                "action": "close",
                "alias": alias,
                "body": {"user": "aegis", "source": "aegis", "note": note},
            }
        title = str(incident.get("title") or "Aegis incident")
        root = str(incident.get("root_cause_key") or "unknown")
        if event == EVENT_ESCALATED:
            title = f"Remediation escalated: {title}"
        details = {
            key: _plain(incident[key], OPSGENIE_DETAIL_MAX_CHARS)
            for key in INCIDENT_FIELDS
            if incident.get(key) is not None
        }
        details.update(
            {key.lower(): _plain(value, OPSGENIE_DETAIL_MAX_CHARS) for key, value in _extra_lines(extra)}
        )
        return {
            "action": "create",
            "alias": alias,
            "body": {
                "message": _plain(f"{title} ({root})", OPSGENIE_MESSAGE_MAX_CHARS),
                "alias": alias,
                "priority": OPSGENIE_PRIORITY.get(str(incident.get("severity") or ""), "P3"),
                "source": "aegis",
                "details": details,
            },
        }

    @staticmethod
    def build_teams_payload(event: str, incident: dict[str, Any], **extra: Any) -> dict[str, Any]:
        """Build a Teams Workflows message carrying one Adaptive Card; text is made inert."""
        heading = f"Aegis incident {SLACK_ACTIONS.get(event, event)}"
        body: list[dict[str, Any]] = [
            {"type": "TextBlock", "text": heading, "weight": "Bolder", "size": "Medium", "wrap": True}
        ]
        if event == EVENT_TEST:
            body[0]["text"] = "Aegis notification test"
            body.append({"type": "TextBlock", "text": "Teams delivery is working.", "wrap": True})
        else:
            body.append(
                {
                    "type": "TextBlock",
                    "text": _teams_text(incident.get("title") or "Incident"),
                    "weight": "Bolder",
                    "wrap": True,
                }
            )
            facts = [
                ("Severity", incident.get("severity") or "unknown"),
                ("Status", incident.get("status") or "unknown"),
                ("Root cause", incident.get("root_cause_key") or "unknown"),
                *_extra_lines(extra),
            ]
            if incident.get("resolved_at"):
                facts.append(("Resolved at", incident["resolved_at"]))
            body.append(
                {
                    "type": "FactSet",
                    "facts": [{"title": title, "value": _teams_text(value)} for title, value in facts],
                }
            )
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": body,
                    },
                }
            ],
        }

    @staticmethod
    def build_email_payload(event: str, incident: dict[str, Any], **extra: Any) -> dict[str, Any]:
        """Build the subject and plain-text body; the subject is one line whatever the title holds."""
        if event == EVENT_TEST:
            return {
                "subject": "[Aegis] notification test",
                "body": "Aegis notification test: email delivery is working.\n",
            }
        title = _plain(incident.get("title") or "Incident", EMAIL_SUBJECT_MAX_CHARS)
        action = SLACK_ACTIONS.get(event, event)
        lines = [
            title,
            "",
            f"Severity: {incident.get('severity') or 'unknown'}",
            f"Status: {incident.get('status') or 'unknown'}",
            f"Root cause: {incident.get('root_cause_key') or 'unknown'}",
            *(f"{label}: {value}" for label, value in _extra_lines(extra)),
        ]
        if incident.get("resolved_at"):
            lines.append(f"Resolved at: {incident['resolved_at']}")
        return {
            "subject": f"[Aegis] incident {action}: {title}"[:EMAIL_SUBJECT_MAX_CHARS],
            "body": "\n".join(lines) + "\n",
        }

    def sign(self, timestamp: str, body: bytes) -> str:
        """HMAC-SHA256 over the timestamp and exact body, in Stripe's header format."""
        message = timestamp.encode("utf-8") + b"." + body
        return "sha256=" + hmac.new(self.secret, message, hashlib.sha256).hexdigest()

    def deliver(self, payload: dict[str, Any]) -> bool:
        """Send one signed event with bounded retries; return whether the receiver accepted it."""
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode(
            "utf-8"
        )
        timestamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Aegis-Webhook/1.0",
            EVENT_HEADER: str(payload.get("event", "")),
            DELIVERY_HEADER: str(payload.get("delivery_id", "")),
            TIMESTAMP_HEADER: timestamp,
            SIGNATURE_HEADER: self.sign(timestamp, body),
        }
        return self._post_with_retries(
            self.url, body, headers, f"webhook {payload.get('event')}"
        )

    def deliver_job(self, job: dict[str, Any]) -> bool:
        """Deliver one queued destination job and record its outcome."""
        kind = job.get("kind")
        payload = job.get("payload")
        if kind not in DESTINATIONS:
            logger.warning("Unknown notification destination %r; dropping", kind)
            return False
        event = str(job.get("event") or "")
        incident_id = job.get("incident_id")
        if not isinstance(payload, dict):
            logger.warning("Notification job has no payload; dropping")
            self._record(kind, "failed", None, event, incident_id)
            return False
        if kind == "webhook":
            delivered = self.deliver(payload)
        elif kind == "slack":
            delivered = self._post_json(self.slack_url, payload, "slack")
        elif kind == "pagerduty":
            delivered = self._post_json(self.pagerduty_url, payload, "pagerduty")
        elif kind == "opsgenie":
            delivered = self._deliver_opsgenie(payload)
        elif kind == "teams":
            delivered = self._post_json(self.teams_url, payload, "teams")
        else:
            delivered = self._deliver_email(payload)
        self._record(
            kind, "delivered" if delivered else "failed", payload, event, incident_id
        )
        return delivered

    def status(self) -> dict[str, Any]:
        """Delivery health without endpoint URLs or credentials."""
        configured = self._configured()
        scheduled_pauses = {
            name: self._scheduled_pause(name) for name in DESTINATIONS
        }
        next_changes = {
            name: self._next_window_change(name) for name in DESTINATIONS
        }
        next_labels: dict[str, str | None] = {}
        for name in DESTINATIONS:
            change = next_changes[name]
            next_labels[name] = change.isoformat() if change is not None else None
        with self._stats_lock:
            destinations = {
                name: {
                    "configured": configured[name],
                    "paused": name in self._paused,
                    "scheduled_pause": scheduled_pauses[name],
                    "pause_windows": self.pause_window_labels(name),
                    "pause_windows_source": "saved"
                    if name in self.saved_windows
                    else "configured",
                    "pause_next_change": next_labels[name],
                    "active": configured[name]
                    and name not in self._paused
                    and not scheduled_pauses[name],
                    "queue_depth": self._queues[name].qsize(),
                    **self._stats[name],
                }
                for name in DESTINATIONS
            }
        upcoming = [change for change in next_changes.values() if change is not None]
        return {
            "enabled": self.enabled,
            "worker_running": bool(self._threads)
            and all(thread.is_alive() for thread in self._threads.values()),
            "queue_depth": sum(item.qsize() for item in self._queues.values()),
            "timezone": self.timezone_name,
            "scheduled_pause": any(scheduled_pauses.values()),
            "next_pause_change": min(upcoming).isoformat() if upcoming else None,
            "destinations": destinations,
        }

    def _record(
        self,
        destination: str,
        result: str,
        payload: dict[str, Any] | None = None,
        event: str | None = None,
        incident_id: str | None = None,
    ) -> None:
        """Count one delivery outcome for the status view, metrics and Settings history."""
        if destination not in self._stats:
            return
        NOTIFICATION_DELIVERIES.labels(destination, result).inc()
        now = datetime.now(UTC).isoformat()
        with self._stats_lock:
            stats = self._stats[destination]
            if result == "delivered":
                stats["delivered"] += 1
                stats["last_success_at"] = now
            elif result == "failed":
                stats["failed"] += 1
                stats["last_failure_at"] = now
            elif result == "dropped":
                stats["dropped"] += 1
        if self._history is None:
            return
        recorded_event = event or str((payload or {}).get("event") or "")
        recorded_incident = incident_id
        if recorded_incident is None and isinstance(payload, dict):
            incident = payload.get("incident")
            if isinstance(incident, dict):
                recorded_incident = incident.get("id")
        try:
            self._history(destination, recorded_event, result, recorded_incident)
        except Exception:
            logger.exception("Could not record notification delivery history")

    def _post_json(
        self,
        url: str,
        payload: dict[str, Any],
        destination: str,
        extra_headers: dict[str, str] | None = None,
    ) -> bool:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True, default=str).encode(
            "utf-8"
        )
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Aegis-Notifier/1.0",
            **(extra_headers or {}),
        }
        return self._post_with_retries(url, body, headers, destination)

    def _deliver_opsgenie(self, payload: dict[str, Any]) -> bool:
        """Create or close one alert; the alias in the path is percent-encoded."""
        action, alias, body = payload.get("action"), payload.get("alias"), payload.get("body")
        if not isinstance(alias, str) or not isinstance(body, dict):
            logger.warning("Opsgenie job is malformed; dropping")
            return False
        if action == "create":
            url = f"{self.opsgenie_url}/v2/alerts"
        elif action == "close":
            url = f"{self.opsgenie_url}/v2/alerts/{quote(alias, safe='')}/close?identifierType=alias"
        else:
            logger.warning("Opsgenie job has an unknown action; dropping")
            return False
        return self._post_json(
            url, body, "opsgenie", {"Authorization": f"GenieKey {self.opsgenie_key}"}
        )

    def _connect_smtp(self) -> smtplib.SMTP:
        host, port = self.smtp_host, self.settings.smtp_port
        timeout = float(self.settings.webhook_timeout_seconds)
        if self.settings.smtp_security == "ssl":
            return smtplib.SMTP_SSL(host, port, timeout=timeout, context=ssl.create_default_context())
        return smtplib.SMTP(host, port, timeout=timeout)

    def _send_email(self, subject: str, body: str) -> None:
        message = EmailMessage()
        message["From"] = self.email_from
        message["To"] = ", ".join(self.email_to)
        message["Subject"] = subject
        message["Date"] = format_datetime(datetime.now(UTC))
        message["Message-ID"] = make_msgid(domain=self.email_from.rpartition("@")[2])
        message.set_content(body)
        with self._smtp_factory() as smtp:
            if self.settings.smtp_security == "starttls":
                smtp.starttls(context=ssl.create_default_context())
            if self.settings.smtp_username:
                smtp.login(self.settings.smtp_username, self.settings.smtp_password)
            smtp.send_message(message)

    def _deliver_email(self, payload: dict[str, Any]) -> bool:
        """Send one message with bounded retries; a refusal by the server is not retried."""
        subject, body = payload.get("subject"), payload.get("body")
        if not isinstance(subject, str) or not isinstance(body, str):
            logger.warning("Email job is malformed; dropping")
            return False
        attempts = max(1, self.settings.webhook_max_attempts)
        for attempt in range(attempts):
            try:
                self._send_email(subject, body)
                return True
            except (ValueError, smtplib.SMTPRecipientsRefused) as exc:
                logger.warning("Email was not sent: %s", error_summary(exc))
                return False
            except smtplib.SMTPResponseException as exc:
                logger.warning("SMTP server answered %s", exc.smtp_code)
                if exc.smtp_code >= 500:
                    return False
            except OSError as exc:
                logger.warning("Email delivery failed: %s", error_summary(exc))
            if attempt + 1 < attempts:
                time.sleep(self.settings.webhook_backoff_ms / 1000 * (2**attempt))
        logger.error("Email delivery failed after %s attempt(s)", attempts)
        return False

    def _post_with_retries(
        self, url: str, body: bytes, headers: dict[str, str], label: str
    ) -> bool:
        attempts = max(1, self.settings.webhook_max_attempts)
        for attempt in range(attempts):
            try:
                response = self._client.post(url, content=body, headers=headers)
                if response.status_code < 300:
                    return True
                if response.status_code < 500 and response.status_code != 429:
                    logger.warning(
                        "Notification receiver rejected %s with HTTP %s",
                        label,
                        response.status_code,
                    )
                    return False
                logger.warning(
                    "Notification receiver returned HTTP %s for %s",
                    response.status_code,
                    label,
                )
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning("Notification delivery of %s failed: %s", label, error_summary(exc))
            if attempt + 1 < attempts:
                time.sleep(self.settings.webhook_backoff_ms / 1000 * (2**attempt))
        logger.error(
            "Notification delivery of %s failed after %s attempt(s)", label, attempts
        )
        return False

    def _run(self, destination: str) -> None:
        jobs = self._queues[destination]
        while True:
            try:
                job = jobs.get(timeout=0.2)
            except queue.Empty:
                if self._stop.is_set():
                    return
                continue
            try:
                if job is None:
                    return
                self.deliver_job(job)
            except Exception:
                logger.exception("Notification worker failed while delivering an event")
            finally:
                jobs.task_done()
