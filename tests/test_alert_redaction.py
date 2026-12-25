"""Sensitive alert labels and annotations never reach storage, the API, notifications or exports.

The PostgreSQL cases run when AEGIS_TEST_DATABASE_URL names a database (see conftest.py).
"""

import json
import uuid

import pytest
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.alert_instances import identify
from aegis.alertmanager import map_alert, scrub_incident
from aegis.control_plane import app
from aegis.models import AlertmanagerAlert
from aegis.notifications import WebhookNotifier


@pytest.fixture
def _app_incidents(monkeypatch):
    """Remove what a test puts in the app's shared store."""
    monkeypatch.setattr(control_plane.engine, "_spawn_investigation", lambda incident_id: None)
    yield
    store = control_plane.store
    with store.lock:
        for table, column in (("events", "incident_id"), ("incidents", "id")):
            store.db.execute(
                f"DELETE FROM {table} WHERE {column} IN "
                "(SELECT id FROM incidents WHERE root_cause_key LIKE 'alertmanager:%')"
            )
        store.db.commit()

PASSWORD = "hunter2"
TOKEN = "ghp_" + "a1B2" * 9
EMAIL = "jane.doe@example.com"
SECRETS = (PASSWORD, TOKEN, EMAIL, "s3cr3tpw", "203.0.113.7")


def alert(status="firing", fingerprint="f1", **labels):
    named = {"alertname": "PodCrashLooping", "service": "payments", "pod": "payments-1"}
    return AlertmanagerAlert(
        status=status,
        fingerprint=fingerprint,
        startsAt="2026-01-01T00:00:00Z",
        labels={**named, **labels},
        annotations={
            "summary": f"Login fails for {EMAIL} with {PASSWORD}",
            "description": f"postgres://admin:s3cr3tpw@db.internal refused {TOKEN}",
        },
    )


def sensitive(status="firing", fingerprint="f1", **labels):
    return alert(
        status,
        fingerprint,
        db_password=PASSWORD,
        api_token=TOKEN,
        owner=EMAIL,
        client_ip="203.0.113.7",
        **labels,
    )


def file(store, one, incident_id="inc-1"):
    mapped = map_alert(one)
    return store.record_alert(
        incident_id, mapped.title, mapped.severity.value, mapped.root, mapped.evidence,
        mapped.instance, reopen_seconds=300,
    )


def stored(store):
    """Everything the store holds about its incidents, as one text."""
    incidents = list(store.iter_incidents())
    return json.dumps([incidents, [store.events(one["id"]) for one in incidents]])


def assert_clean(text):
    assert [secret for secret in SECRETS if secret in text] == []


def test_nothing_sensitive_is_stored_or_sent(make_store):
    store = make_store()
    incident, _ = file(store, sensitive())

    assert_clean(stored(store))
    for build in (
        WebhookNotifier.build_payload, WebhookNotifier.build_slack_payload,
        WebhookNotifier.build_teams_payload, WebhookNotifier.build_email_payload,
    ):
        assert_clean(json.dumps(build("incident.opened", incident)))


def test_what_tells_instances_apart_stays_readable():
    labels = map_alert(sensitive(instance="10.0.0.5:9100", secret_name="tls-cert")).evidence["labels"]

    assert labels["pod"] == "payments-1"
    assert labels["instance"] == "10.0.0.5:9100"
    assert labels["secret_name"] == "tls-cert"
    assert labels["db_password"] == "[redacted:secret]"


def test_instances_that_differ_only_in_a_secret_stay_distinct():
    first = map_alert(alert(fingerprint="", session_token="one-session"))
    second = map_alert(alert(fingerprint="", session_token="two-session"))
    assert first.instance.key != second.instance.key
    assert first.instance.labels == second.instance.labels


def test_services_that_redact_alike_are_still_different_incidents():
    first = map_alert(alert(service="a@example.com")).root
    second = map_alert(alert(service="b@example.com")).root

    assert first != second
    assert "example.com" not in first + second


def save_as_an_earlier_release_did(store, labels, incident_id="inc-old"):
    evidence = {
        "source": "alertmanager", "alertname": labels["alertname"], "labels": labels,
        "annotations": {"summary": f"Login fails with {PASSWORD}", "description": ""},
        "fingerprint": "", "starts_at": "",
    }
    store.upsert_incident(
        incident_id, f"Login fails with {PASSWORD}", "high",
        f"alertmanager:{labels['alertname']}:{labels['service']}", evidence,
    )


def test_an_upgrade_scrubs_stored_alerts_and_keeps_their_identity(make_store):
    store = make_store()
    labels = {"alertname": "PodCrashLooping", "service": EMAIL, "db_password": PASSWORD}
    save_as_an_earlier_release_did(store, labels)

    assert store.rewrite_alert_incidents(scrub_incident) == 1
    assert store.rewrite_alert_incidents(scrub_incident) == 0
    assert_clean(stored(store))

    mapped = map_alert(AlertmanagerAlert(status="resolved", labels=labels))
    incident, outcome = store.resolve_alert(mapped.root, mapped.instance, resolvable={"open"})
    assert outcome == "resolved" and incident["id"] == "inc-old"


def test_an_upgrade_leaves_clean_incidents_alone(make_store):
    store = make_store()
    file(store, alert(fingerprint="f1"))
    mapped = map_alert(AlertmanagerAlert(labels={"alertname": "Down"}))
    store.upsert_incident("inc-2", "Down", "high", mapped.root, mapped.evidence)
    before = stored(store)

    # The first incident's annotations held secrets, but were redacted on the way in.
    assert store.rewrite_alert_incidents(scrub_incident) == 0
    assert stored(store) == before


@pytest.mark.usefixtures("_app_incidents")
def test_the_api_and_its_exports_show_nothing_sensitive():
    client = TestClient(app)
    one = sensitive(alertname=f"Leak{uuid.uuid4().hex[:8]}")
    assert client.post("/api/v1/alertmanager", json={"alerts": [one.model_dump()]}).status_code == 200

    incident = control_plane.store.find_active_by_root(map_alert(one).root)
    for path in (
        "/api/incidents",
        f"/api/incidents/{incident['id']}",
        "/api/incidents/export?format=json",
        "/api/incidents/export?format=csv",
        "/api/audit/export?format=json",
    ):
        response = client.get(path)
        assert response.status_code == 200, path
        assert_clean(response.text)


@pytest.mark.usefixtures("_app_incidents")
def test_a_startup_scrubs_what_an_earlier_release_stored(monkeypatch):
    # Startup and shutdown must leave the suite's shared objects usable.
    for target in (control_plane.engine, control_plane.notifier):
        monkeypatch.setattr(target, "start", lambda: None)
        monkeypatch.setattr(target, "stop", lambda: None)
    for target in (control_plane.remediation, control_plane.agent, control_plane.engine.agent,
                   control_plane.telemetry, control_plane.store):
        monkeypatch.setattr(target, "close", lambda: None, raising=False)
    name = f"Old{uuid.uuid4().hex[:8]}"
    save_as_an_earlier_release_did(
        control_plane.store,
        {"alertname": name, "service": "payments", "db_password": PASSWORD},
        incident_id=f"inc-{name}",
    )

    with TestClient(app) as client:
        assert_clean(client.get(f"/api/incidents/inc-{name}").text)


def investigated_by_an_earlier_release(store, labels, incident_id="inc-old"):
    text = ", ".join(f"{key}={value}" for key, value in labels.items())
    citations = [{"source": "alert", "label": "labels", "detail": text, "at": None}]
    store.add_event(incident_id, "agent_completed", "Investigation complete", {"citations": citations})


def test_an_upgrade_scrubs_earlier_investigation_citations(make_store):
    store = make_store()
    labels = {"alertname": "PodCrashLooping", "service": "payments", "db_password": PASSWORD}
    save_as_an_earlier_release_did(store, labels)
    investigated_by_an_earlier_release(store, labels)

    store.rewrite_alert_incidents(scrub_incident)

    assert_clean(stored(store))


def test_an_upgrade_finds_secrets_in_citations_that_outlived_their_evidence(make_store):
    store = make_store()
    labels = {"alertname": "PodCrashLooping", "service": "payments"}
    save_as_an_earlier_release_did(store, labels)
    investigated_by_an_earlier_release(store, {**labels, "session_id": "s3cr3tpw"})
    store.add_event("inc-old", "resolved", "Resolved manually: rotated s3cr3tpw")

    store.rewrite_alert_incidents(scrub_incident)

    assert "s3cr3tpw" not in json.dumps(store.events("inc-old")[0]["data"])
    assert "rotated [redacted:secret]" in stored(store)


@pytest.mark.parametrize("label", ["client_ip", "remote_ip_address"])
def test_a_client_address_repeated_in_an_annotation_is_removed(label):
    one = AlertmanagerAlert(
        labels={"alertname": "LoginFlood", label: "203.0.113.7"},
        annotations={"summary": "Login flood from 203.0.113.7"},
    )

    mapped = map_alert(one)

    assert "203.0.113.7" not in json.dumps([mapped.title, mapped.evidence])


def test_identity_labels_are_redacted():
    assert identify("f", {"password": PASSWORD, "pod": "p"}, "").labels["password"] == "[redacted:secret]"
