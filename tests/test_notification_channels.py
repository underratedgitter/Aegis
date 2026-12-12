"""Opsgenie, Microsoft Teams and email: configured, delivered by fakes only, and off by default."""

import json
import smtplib

import httpx
import pytest
from fastapi.testclient import TestClient

from aegis import control_plane, notifications
from aegis.notifications import (
    DESTINATIONS,
    EVENT_ESCALATED,
    EVENT_OPENED,
    EVENT_RESOLVED,
    EVENT_TEST,
    WebhookNotifier,
)
from aegis.settings import Settings, SettingsError

INCIDENT = {
    "id": "inc-1",
    "title": "Checkout is failing",
    "severity": "high",
    "status": "open",
    "root_cause_key": "service:checkout",
    "first_seen": "2026-01-01T00:00:00+00:00",
    "resolved_at": None,
    "data": {"investigation": {"evidence": ["must not leave the process"]}},
}
OPSGENIE = {"opsgenie_api_key": "og-secret-key", "opsgenie_url": "https://api.opsgenie.test"}
TEAMS = {"teams_webhook_url": "https://teams.example.test/workflows/secret-path"}
EMAIL = {
    "smtp_host": "smtp.example.test",
    "email_from": "aegis@example.test",
    "email_to": "oncall@example.test, lead@example.test",
}


@pytest.fixture(autouse=True)
def _no_real_mail(monkeypatch):
    """A test that reaches a real SMTP server fails loudly instead of sending."""
    FakeSMTP.instances = []

    def refuse(*args, **kwargs):
        raise AssertionError("a test tried to open a real SMTP connection")

    monkeypatch.setattr(notifications.smtplib, "SMTP", refuse)
    monkeypatch.setattr(notifications.smtplib, "SMTP_SSL", refuse)


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _notifier(handler=None, smtp=None, **overrides):
    values = {"webhook_backoff_ms": 0, **overrides}
    return WebhookNotifier(
        Settings(**values),
        client=_client(handler or (lambda request: httpx.Response(202))),
        smtp_factory=smtp,
    )


class FakeSMTP:
    """Records the conversation; `fail` is raised by send_message, then the next call succeeds."""

    instances: list = []  # noqa: RUF012 - reset by the fixture below

    def __init__(self, failures=()):
        self.failures = list(failures)
        self.calls = []
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.calls.append("quit")

    def starttls(self, context=None):
        self.calls.append(("starttls", context is not None))

    def login(self, user, password):
        self.calls.append(("login", user, password))

    def send_message(self, message):
        if self.failures:
            raise self.failures.pop(0)
        self.calls.append("send")
        self.sent.append(message)


@pytest.fixture
def smtp_script():
    """Factory whose connections replay the given failures, one per attempt."""

    def make(*failures):
        queue = list(failures)
        return lambda: FakeSMTP([queue.pop(0)] if queue else [])

    return make


# ─── Opsgenie ───────────────────────────────────────────────────────────────


def test_opsgenie_opens_an_alert_keyed_by_the_incident_without_evidence():
    payload = _notifier(**OPSGENIE).build_opsgenie_payload(EVENT_OPENED, INCIDENT)

    body = payload["body"]
    assert payload["action"] == "create"
    assert body["alias"] == "aegis-inc-1"
    assert body["priority"] == "P2"
    assert body["message"] == "Checkout is failing (service:checkout)"
    assert body["source"] == "aegis"
    assert "must not leave the process" not in json.dumps(payload)
    assert all(isinstance(value, str) for value in body["details"].values())


def test_opsgenie_message_respects_the_limit_and_escalations_are_marked():
    long = {**INCIDENT, "title": "x" * 400, "severity": "critical"}
    notifier = _notifier(**OPSGENIE)

    body = notifier.build_opsgenie_payload(EVENT_ESCALATED, long, verification="failed")["body"]

    assert len(body["message"]) == 130
    assert body["priority"] == "P1"
    assert body["details"]["verification"] == "failed"
    assert notifier.build_opsgenie_payload(EVENT_ESCALATED, INCIDENT)["body"]["message"].startswith(
        "Remediation escalated: "
    )


def test_opsgenie_resolution_closes_the_same_alias_and_a_test_closes_a_throwaway_one():
    notifier = _notifier(**OPSGENIE)

    closed = notifier.build_opsgenie_payload(EVENT_RESOLVED, INCIDENT, resolution="manual")
    test = notifier.build_opsgenie_payload(EVENT_TEST, {**INCIDENT, "id": "test-abc"})

    assert closed["action"] == "close"
    assert closed["alias"] == "aegis-inc-1"
    assert "manual" in closed["body"]["note"]
    assert test["action"] == "close"
    assert test["alias"] == "aegis-test-abc"


def test_opsgenie_delivery_uses_the_key_header_and_the_alert_urls():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(202, json={"result": "Request will be processed"})

    notifier = _notifier(handler, **OPSGENIE)
    create = notifier.build_opsgenie_payload(EVENT_OPENED, INCIDENT)
    close = notifier.build_opsgenie_payload(EVENT_RESOLVED, INCIDENT)

    assert notifier.deliver_job({"kind": "opsgenie", "payload": create}) is True
    assert notifier.deliver_job({"kind": "opsgenie", "payload": close}) is True

    assert str(seen[0].url) == "https://api.opsgenie.test/v2/alerts"
    assert seen[0].headers["Authorization"] == "GenieKey og-secret-key"
    assert json.loads(seen[0].content)["alias"] == "aegis-inc-1"
    assert str(seen[1].url) == "https://api.opsgenie.test/v2/alerts/aegis-inc-1/close?identifierType=alias"
    assert "X-Aegis-Signature" not in seen[0].headers


def test_opsgenie_retries_server_errors_but_not_a_rejected_key():
    calls = []

    def flaky(request):
        calls.append(request)
        return httpx.Response(503 if len(calls) == 1 else 202)

    notifier = _notifier(flaky, **OPSGENIE)
    payload = notifier.build_opsgenie_payload(EVENT_OPENED, INCIDENT)
    assert notifier.deliver_job({"kind": "opsgenie", "payload": payload}) is True
    assert len(calls) == 2

    rejected = []
    notifier = _notifier(lambda request: rejected.append(request) or httpx.Response(401), **OPSGENIE)
    assert notifier.deliver_job({"kind": "opsgenie", "payload": payload}) is False
    assert len(rejected) == 1


# ─── Microsoft Teams ────────────────────────────────────────────────────────


def test_teams_card_is_an_adaptive_card_with_the_incident_summary():
    card = _notifier(**TEAMS).build_teams_payload(EVENT_OPENED, INCIDENT)

    assert card["type"] == "message"
    [attachment] = card["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    content = attachment["content"]
    assert content["type"] == "AdaptiveCard"
    text = json.dumps(content)
    assert "Checkout is failing" in text
    assert "service:checkout" in text
    assert "must not leave the process" not in text


def test_teams_text_cannot_inject_markdown_links_or_mentions():
    hostile = {**INCIDENT, "title": "[click](https://evil.test) <at>everyone</at> *bold*"}

    card = _notifier(**TEAMS).build_teams_payload(
        EVENT_RESOLVED, hostile, resolution="manual", note="[x](https://evil.test)"
    )

    text = json.dumps(card)
    assert "[click]" not in text
    assert "<at>" not in text
    assert "[x]" not in text


def test_teams_delivery_posts_to_the_workflow_url_unsigned():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(202)

    notifier = _notifier(handler, **TEAMS)
    card = notifier.build_teams_payload(EVENT_OPENED, INCIDENT)

    assert notifier.deliver_job({"kind": "teams", "payload": card}) is True
    assert str(seen[0].url) == TEAMS["teams_webhook_url"]
    assert "X-Aegis-Signature" not in seen[0].headers
    assert json.loads(seen[0].content)["type"] == "message"


def test_teams_test_card_says_it_is_a_test():
    notifier = _notifier(**TEAMS)
    notifier.test("teams")

    job = notifier._queues["teams"].get_nowait()
    assert "notification test" in json.dumps(job["payload"]).lower()


# ─── Email ──────────────────────────────────────────────────────────────────


def test_email_message_has_a_clean_subject_and_only_the_incident_summary():
    notifier = _notifier(**EMAIL)
    hostile = {**INCIDENT, "title": "Checkout down\r\nBcc: attacker@example.test"}

    payload = notifier.build_email_payload(EVENT_OPENED, hostile)

    assert "\n" not in payload["subject"]
    assert payload["subject"].startswith("[Aegis] incident opened: Checkout down")
    assert "Severity: high" in payload["body"]
    assert "must not leave the process" not in payload["body"]


def test_email_goes_to_every_recipient_over_starttls_before_any_login(smtp_script):
    factory = smtp_script()
    notifier = _notifier(
        smtp=factory, smtp_username="mailer", smtp_password="mail-secret", **EMAIL
    )
    payload = notifier.build_email_payload(EVENT_OPENED, INCIDENT)

    assert notifier.deliver_job({"kind": "email", "payload": payload}) is True

    [connection] = FakeSMTP.instances
    assert connection.calls == [("starttls", True), ("login", "mailer", "mail-secret"), "send", "quit"]
    [message] = connection.sent
    assert message["From"] == "aegis@example.test"
    assert message["To"] == "oncall@example.test, lead@example.test"
    assert message["Subject"] == payload["subject"]
    assert message["Bcc"] is None


def test_email_without_credentials_skips_login(smtp_script):
    notifier = _notifier(smtp=smtp_script(), smtp_security="none", **EMAIL)
    payload = notifier.build_email_payload(EVENT_OPENED, INCIDENT)

    assert notifier.deliver_job({"kind": "email", "payload": payload}) is True

    assert FakeSMTP.instances[0].calls == ["send", "quit"]


def test_email_retries_a_transient_failure_but_not_a_refused_recipient(smtp_script):
    payload = _notifier(**EMAIL).build_email_payload(EVENT_OPENED, INCIDENT)

    transient = _notifier(
        smtp=smtp_script(smtplib.SMTPServerDisconnected("gone")), smtp_security="none", **EMAIL
    )
    assert transient.deliver_job({"kind": "email", "payload": payload}) is True
    assert len(FakeSMTP.instances) == 2

    FakeSMTP.instances.clear()
    for permanent in (
        smtplib.SMTPRecipientsRefused({"oncall@example.test": (550, b"no such user")}),
        smtplib.SMTPAuthenticationError(535, b"bad credentials"),
    ):
        refused = _notifier(smtp=smtp_script(permanent), smtp_security="none", **EMAIL)
        assert refused.deliver_job({"kind": "email", "payload": payload}) is False
    assert len(FakeSMTP.instances) == 2


def test_email_gives_up_after_the_configured_attempts(smtp_script):
    failures = [OSError("unreachable")] * 5
    notifier = _notifier(
        smtp=smtp_script(*failures), smtp_security="none", webhook_max_attempts=2, **EMAIL
    )
    payload = notifier.build_email_payload(EVENT_OPENED, INCIDENT)

    assert notifier.deliver_job({"kind": "email", "payload": payload}) is False
    assert len(FakeSMTP.instances) == 2


@pytest.mark.parametrize(
    ("security", "expected"),
    [("starttls", ("SMTP", True)), ("ssl", ("SMTP_SSL", False)), ("none", ("SMTP", False))],
)
def test_the_default_connection_matches_the_configured_security(monkeypatch, security, expected):
    opened = []

    class Recorder(FakeSMTP):
        def __init__(self, host, port, timeout=None, context=None):
            super().__init__()
            opened.append((type(self).__name__, host, port, timeout, context is not None))

    monkeypatch.setattr(notifications.smtplib, "SMTP", type("SMTP", (Recorder,), {}))
    monkeypatch.setattr(notifications.smtplib, "SMTP_SSL", type("SMTP_SSL", (Recorder,), {}))
    notifier = WebhookNotifier(
        Settings(smtp_security=security, smtp_port=2525, webhook_timeout_seconds=7, **EMAIL)
    )

    notifier.deliver_job({"kind": "email", "payload": notifier.build_email_payload(EVENT_OPENED, INCIDENT)})

    name, host, port, timeout, has_context = opened[0]
    assert (name, host, port, timeout) == (expected[0], "smtp.example.test", 2525, 7)
    assert has_context is (security == "ssl")
    assert FakeSMTP.instances[0].calls[0] == (("starttls", True) if security == "starttls" else "send")


def test_an_email_test_sends_a_message_marked_as_a_test(smtp_script):
    notifier = _notifier(smtp=smtp_script(), smtp_security="none", **EMAIL)

    assert notifier.test("email") == ["email"]
    job = notifier._queues["email"].get_nowait()

    assert job["payload"]["subject"] == "[Aegis] notification test"
    assert notifier.deliver_job(job) is True


# ─── Shared behaviour ───────────────────────────────────────────────────────


def test_every_new_channel_is_off_by_default():
    notifier = WebhookNotifier(Settings())

    assert notifier.enabled is False
    for name in ("opsgenie", "teams", "email"):
        assert notifier.is_configured(name) is False
        assert notifier.status()["destinations"][name]["configured"] is False
    assert notifier.test("all") == []
    notifier.close()


def test_each_configured_channel_gets_one_job_and_the_others_none():
    notifier = _notifier(**OPSGENIE, **TEAMS, **EMAIL)

    notifier.notify(EVENT_OPENED, INCIDENT)

    depths = {name: d["queue_depth"] for name, d in notifier.status()["destinations"].items()}
    assert depths == {
        "webhook": 0, "slack": 0, "pagerduty": 0, "opsgenie": 1, "teams": 1, "email": 1,
    }
    assert notifier.status()["enabled"] is True


def test_status_and_history_never_carry_the_new_credentials():
    notifier = _notifier(
        **OPSGENIE, **TEAMS, **EMAIL, smtp_username="mailer", smtp_password="mail-secret"
    )

    text = json.dumps(notifier.status())

    for secret in ("og-secret-key", "secret-path", "mail-secret", "mailer", "oncall@example.test"):
        assert secret not in text


def test_a_paused_channel_is_skipped_and_a_failed_send_is_counted():
    notifier = _notifier(lambda request: httpx.Response(401), **OPSGENIE, **TEAMS)
    notifier.set_paused("opsgenie", True)

    notifier.notify(EVENT_OPENED, INCIDENT)
    assert notifier._queues["opsgenie"].qsize() == 0
    assert notifier._queues["teams"].qsize() == 1

    notifier.deliver_job(notifier._queues["teams"].get_nowait())
    assert notifier.status()["destinations"]["teams"]["failed"] == 1


def test_each_new_channel_has_its_own_quiet_windows():
    settings = Settings(
        opsgenie_pause_windows="22:00-07:00",
        teams_pause_windows="12:00-12:30",
        email_pause_windows="01:00-02:00",
    )

    assert settings.pause_windows_for("opsgenie") == ((22 * 60, 7 * 60),)
    assert settings.pause_windows_for("teams") == ((12 * 60, 12 * 60 + 30),)
    assert settings.pause_windows_for("email") == ((60, 120),)


def test_destinations_are_named_once_for_the_api():
    assert DESTINATIONS == ("webhook", "slack", "pagerduty", "opsgenie", "teams", "email")


@pytest.mark.parametrize("destination", ["opsgenie", "teams", "email"])
def test_the_api_accepts_the_new_destinations(monkeypatch, destination):
    queued = []
    monkeypatch.setattr(control_plane.notifier, "test", lambda name: queued.append(name) or [name])
    client = TestClient(control_plane.app)

    assert client.post("/api/notifications/test", json={"destination": destination}).json() == {
        "queued": [destination]
    }
    assert client.get("/api/notifications/history", params={"destination": destination}).status_code == 200
    assert client.get("/api/notifications/history/export", params={"destination": destination}).status_code == 200
    assert queued == [destination]


# ─── Settings ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("overrides", "variable"),
    [
        ({"opsgenie_api_key": "k" * 256}, "AEGIS_OPSGENIE_API_KEY"),
        ({"opsgenie_api_key": "bad\nkey"}, "AEGIS_OPSGENIE_API_KEY"),
        ({**OPSGENIE, "opsgenie_url": "http://api.opsgenie.test"}, "AEGIS_OPSGENIE_URL"),
        ({"teams_webhook_url": "ftp://teams.example.test/x"}, "AEGIS_TEAMS_WEBHOOK_URL"),
        ({"teams_webhook_url": "http://teams.example.test/x"}, "AEGIS_TEAMS_WEBHOOK_URL"),
        ({"smtp_host": "smtp.example.test"}, "AEGIS_EMAIL_FROM"),
        ({"email_to": "oncall@example.test"}, "AEGIS_SMTP_HOST"),
        ({**EMAIL, "email_from": "not-an-address"}, "AEGIS_EMAIL_FROM"),
        ({**EMAIL, "email_to": "a@example.test, nope"}, "AEGIS_EMAIL_TO"),
        ({**EMAIL, "email_to": "a@example.test\nBcc: b@example.test"}, "AEGIS_EMAIL_TO"),
        ({**EMAIL, "smtp_security": "tls"}, "AEGIS_SMTP_SECURITY"),
        ({**EMAIL, "smtp_port": 0}, "AEGIS_SMTP_PORT"),
        ({**EMAIL, "smtp_port": 70000}, "AEGIS_SMTP_PORT"),
        ({**EMAIL, "smtp_username": "mailer"}, "AEGIS_SMTP_PASSWORD"),
        ({**EMAIL, "smtp_password": "mail-secret"}, "AEGIS_SMTP_USERNAME"),
        (
            {**EMAIL, "smtp_username": "mailer", "smtp_password": "mail-secret", "smtp_security": "none"},
            "AEGIS_SMTP_SECURITY",
        ),
        ({"opsgenie_pause_windows": "24:00-07:00"}, "AEGIS_OPSGENIE_PAUSE_WINDOWS"),
        ({"teams_pause_windows": "bad"}, "AEGIS_TEAMS_PAUSE_WINDOWS"),
        ({"email_pause_windows": "22:00"}, "AEGIS_EMAIL_PAUSE_WINDOWS"),
    ],
)
def test_channel_settings_name_the_variable_that_is_wrong(overrides, variable):
    with pytest.raises(SettingsError, match=variable) as exc:
        Settings(**overrides)
    for secret in ("secret-path", "mail-secret", "og-secret-key"):
        assert secret not in str(exc.value)


def test_channels_are_off_by_default_and_secrets_stay_out_of_repr():
    settings = Settings()
    assert (settings.opsgenie_api_key, settings.teams_webhook_url, settings.smtp_host) == ("", "", "")
    assert settings.smtp_port == 587
    assert settings.smtp_security == "starttls"
    assert settings.opsgenie_url == "https://api.opsgenie.com"

    text = repr(
        Settings(**OPSGENIE, **TEAMS, **EMAIL, smtp_username="mailer", smtp_password="mail-secret")
    )
    for secret in ("og-secret-key", "secret-path", "mail-secret"):
        assert secret not in text
