"""POST /api/v1/alertmanager turns Alertmanager notifications into incidents."""

import pytest
from fastapi.testclient import TestClient

from aegis import alert_instances, control_plane
from aegis.alertmanager import map_alert
from aegis.control_plane import app, store
from aegis.models import AlertmanagerAlert
from aegis.rbac import ROLE_PERMISSIONS, Permission, Role

URL = "/api/v1/alertmanager"
ADMIN = {"Authorization": "Bearer admin-key"}


def alert(name="HighErrorRate", status="firing", **extra):
    labels = {"alertname": name, "severity": "critical", "service": "payments", **extra.pop("labels", {})}
    return {
        "status": status,
        "labels": labels,
        "annotations": {"summary": "Error rate above 5%", "description": "payments is failing"},
        "startsAt": "2026-01-01T00:00:00Z",
        "endsAt": "0001-01-01T00:00:00Z",
        "fingerprint": "abc123",
        "generatorURL": "http://prometheus.example/graph?g0.expr=up",
        **extra,
    }


def payload(*alerts, status="firing"):
    return {
        "version": "4",
        "groupKey": "{}:{alertname=\"HighErrorRate\"}",
        "status": status,
        "receiver": "aegis",
        "groupLabels": {"alertname": "HighErrorRate"},
        "commonLabels": {},
        "externalURL": "http://alertmanager.example",
        "alerts": list(alerts),
    }


def alertmanager_incidents():
    return [i for i in store.list_incidents(limit=200) if i["root_cause_key"].startswith("alertmanager:")]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
    control_plane._auth_failures.reset()
    control_plane.engine._spawn_investigation = lambda incident_id: None  # type: ignore[method-assign]
    yield
    with store.lock:
        store.db.execute("DELETE FROM events WHERE incident_id IN (SELECT id FROM incidents WHERE root_cause_key LIKE 'alertmanager:%')")
        store.db.execute("DELETE FROM incidents WHERE root_cause_key LIKE 'alertmanager:%'")
        store.db.commit()
    control_plane.engine.__dict__.pop("_spawn_investigation", None)


@pytest.fixture
def client():
    return TestClient(app)


def test_a_firing_alert_opens_one_incident_with_its_labels_as_evidence(client):
    response = client.post(URL, json=payload(alert()), headers=ADMIN)

    assert response.status_code == 200
    assert response.json() == {"received": 1, "opened": 1, "updated": 0, "resolved": 0, "ignored": 0}
    (incident,) = alertmanager_incidents()
    assert incident["root_cause_key"] == "alertmanager:HighErrorRate:payments"
    assert incident["title"] == "Error rate above 5%"
    assert incident["severity"] == "critical"
    evidence = incident["data"]["latest_evidence"]
    assert evidence["source"] == "alertmanager"
    assert evidence["labels"]["service"] == "payments"
    assert "rule" not in evidence  # a catalog rule name would change how the incident is treated


def test_a_repeat_notification_updates_the_same_incident(client):
    client.post(URL, json=payload(alert()), headers=ADMIN)

    again = client.post(URL, json=payload(alert()), headers=ADMIN)

    assert again.json()["opened"] == 0 and again.json()["updated"] == 1
    assert len(alertmanager_incidents()) == 1


def test_distinct_alerts_and_services_are_separate_incidents(client):
    body = payload(alert("HighErrorRate"), alert("HighLatency"), alert("HighErrorRate", labels={"service": "search"}))

    response = client.post(URL, json=body, headers=ADMIN)

    assert response.json()["opened"] == 3
    assert {i["root_cause_key"] for i in alertmanager_incidents()} == {
        "alertmanager:HighErrorRate:payments",
        "alertmanager:HighLatency:payments",
        "alertmanager:HighErrorRate:search",
    }


def test_a_resolved_alert_resolves_its_incident(client):
    client.post(URL, json=payload(alert()), headers=ADMIN)

    response = client.post(URL, json=payload(alert(status="resolved"), status="resolved"), headers=ADMIN)

    assert response.json()["resolved"] == 1
    (incident,) = alertmanager_incidents()
    assert incident["status"] == "resolved" and incident["resolved_at"]
    assert "alertmanager" in " ".join(e["message"].lower() for e in store.events(incident["id"]))


def pod(name, status="firing", **extra):
    extra.setdefault("fingerprint", f"fp-{name}")
    return alert(status=status, labels={"pod": name}, **extra)


def send(client, *alerts):
    return client.post(URL, json=payload(*alerts), headers=ADMIN).json()


def test_resolving_one_of_two_firing_instances_keeps_the_incident_open(client):
    send(client, pod("a"), pod("b"))

    counts = send(client, pod("b", "resolved"))

    assert counts["resolved"] == 0 and counts["updated"] == 1
    (incident,) = alertmanager_incidents()
    assert incident["status"] != "resolved"


def statuses():
    return [i["status"] for i in alertmanager_incidents()]


def test_the_incident_resolves_when_the_last_instance_does(client):
    send(client, pod("a"), pod("b"))
    send(client, pod("b", "resolved"))

    counts = send(client, pod("a", "resolved"))

    assert counts["resolved"] == 1 and statuses() == ["resolved"]


def test_duplicate_deliveries_change_nothing_and_notify_once(client, monkeypatch):
    sent = []
    monkeypatch.setattr(control_plane.engine, "_notify", lambda event, incident, **extra: sent.append(event))
    send(client, pod("a"))
    send(client, pod("a"))

    (incident,) = alertmanager_incidents()
    assert len(incident["data"]["evidence"]) == 1
    send(client, pod("a", "resolved"))
    assert send(client, pod("a", "resolved"))["ignored"] == 1
    assert sent == ["incident.opened", "incident.resolved"]
    assert [e["kind"] for e in store.events(incident["id"])].count("resolved") == 1


def test_instances_without_a_fingerprint_are_told_apart_by_their_labels(client):
    send(client, pod("a", fingerprint=None), pod("b", fingerprint=None))

    send(client, pod("a", "resolved", fingerprint=None))
    assert statuses() != ["resolved"]
    send(client, pod("b", "resolved", fingerprint=None))
    assert statuses() == ["resolved"]


def test_a_stale_resolution_does_not_close_a_newer_firing(client):
    send(client, pod("a", startsAt="2026-01-01T02:00:00Z"))

    counts = send(client, pod("a", "resolved", startsAt="2026-01-01T01:00:00.5Z"))

    assert counts["ignored"] == 1 and statuses() != ["resolved"]


@pytest.mark.parametrize("resolved_first", [True, False])
def test_one_notification_that_replaces_an_instance_keeps_the_incident_open(client, monkeypatch, resolved_first):
    send(client, pod("a"))
    sent = []
    monkeypatch.setattr(control_plane.engine, "_notify", lambda event, incident, **extra: sent.append(event))
    batch = [pod("a", "resolved"), pod("b")]

    send(client, *(batch if resolved_first else reversed(batch)))

    assert len(alertmanager_incidents()) == 1 and statuses() != ["resolved"]
    assert sent == []


def test_a_resolution_with_an_earlier_start_closes_the_episode_it_ended_after(client):
    send(client, pod("a", startsAt="2026-01-01T10:00:15Z"))

    send(client, pod("a", "resolved", startsAt="2026-01-01T10:00:05Z", endsAt="2026-01-01T10:30:00Z"))

    assert statuses() == ["resolved"]


def test_a_resolution_that_ended_before_the_recorded_episode_is_ignored(client):
    send(client, pod("a", startsAt="2026-01-01T10:00:00Z"))

    counts = send(client, pod("a", "resolved", startsAt="2026-01-01T08:00:00Z", endsAt="2026-01-01T09:00:00Z"))

    assert counts["ignored"] == 1 and statuses() != ["resolved"]


def test_the_job_label_survives_a_crowded_alert():
    crowded = {f"a{n:02}": "x" for n in range(30)}
    mapped = map_alert(AlertmanagerAlert(labels={"alertname": "Down", "job": "payments", **crowded}))

    assert mapped.evidence["labels"]["job"] == "payments"


def test_a_stale_firing_does_not_reopen_a_resolved_incident(client):
    send(client, pod("a", startsAt="2026-01-01T02:00:00Z"))
    send(client, pod("a", "resolved", startsAt="2026-01-01T02:00:00Z"))

    counts = send(client, pod("a", startsAt="2026-01-01T01:00:00Z"))

    assert counts["ignored"] == 1 and statuses() == ["resolved"]


def test_a_new_episode_reopens_the_incident_and_needs_resolving_again(client):
    send(client, pod("a"), pod("b"))
    send(client, pod("a", "resolved"), pod("b", "resolved"))

    counts = send(client, pod("a", startsAt="2026-01-01T03:00:00Z"))

    assert counts["opened"] == 1 and statuses() != ["resolved"]
    send(client, pod("a", "resolved", startsAt="2026-01-01T03:00:00Z"))
    assert statuses() == ["resolved"]


def test_a_resolution_that_arrives_after_a_manual_resolve_is_remembered(client):
    send(client, pod("a"), pod("b"))
    (incident,) = alertmanager_incidents()
    client.post(f"/api/incidents/{incident['id']}/resolve", json={"approver": "sam"}, headers=ADMIN)
    send(client, pod("b", "resolved"))

    send(client, pod("a", startsAt="2026-01-01T03:00:00Z"))
    send(client, pod("a", "resolved", startsAt="2026-01-01T03:00:00Z"))

    assert statuses() == ["resolved"]


def test_the_same_alert_name_on_two_services_resolves_separately(client):
    search = {"labels": {"service": "search"}}
    send(client, alert(), alert(**search))

    send(client, alert(status="resolved", **search))

    by_root = {i["root_cause_key"]: i["status"] for i in alertmanager_incidents()}
    assert by_root["alertmanager:HighErrorRate:search"] == "resolved"
    assert by_root["alertmanager:HighErrorRate:payments"] != "resolved"


def as_before_tracking(incident_id):
    """Strip the instance state, leaving an incident as an earlier release stored it."""
    data = store.get_incident(incident_id)["data"]
    del data["alert_instances"], data["alert_tracking_incomplete"]
    store.update_incident(incident_id, data=data)


def test_an_incident_from_before_tracking_waits_for_every_instance_it_saw(client):
    send(client, pod("a"), pod("b"))
    (incident,) = alertmanager_incidents()
    as_before_tracking(incident["id"])

    send(client, pod("b", "resolved"))
    assert statuses() != ["resolved"]
    send(client, pod("a", "resolved"))
    assert statuses() == ["resolved"]


def test_a_resolution_for_an_instance_never_seen_closes_nothing(client):
    send(client, pod("a"))
    (incident,) = alertmanager_incidents()
    as_before_tracking(incident["id"])

    assert send(client, pod("z", "resolved"))["ignored"] == 1
    assert statuses() != ["resolved"]


def test_an_incident_from_before_tracking_with_a_full_history_is_left_to_an_operator(client, monkeypatch):
    monkeypatch.setattr(store, "max_evidence", 2)
    send(client, pod("a"), pod("b"))
    (incident,) = alertmanager_incidents()
    as_before_tracking(incident["id"])

    send(client, pod("a", "resolved"), pod("b", "resolved"))

    assert statuses() != ["resolved"]
    assert "by hand" in store.events(incident["id"])[-1]["message"]


def test_instances_beyond_the_cap_are_bounded_and_block_automatic_resolution(client, monkeypatch):
    monkeypatch.setattr(alert_instances, "MAX_INSTANCES", 2)
    send(client, pod("a"), pod("b"), pod("c"))

    send(client, pod("a", "resolved"), pod("b", "resolved"), pod("c", "resolved"))

    (incident,) = alertmanager_incidents()
    assert len(incident["data"]["alert_instances"]) == 2 and incident["status"] != "resolved"
    assert incident["data"]["alert_tracking_incomplete"] is True


def test_a_long_resolved_instance_makes_room_for_a_new_one(client, monkeypatch):
    monkeypatch.setattr(alert_instances, "MAX_INSTANCES", 2)
    send(client, pod("a"), pod("b"))
    send(client, pod("a", "resolved"))

    send(client, pod("c"))
    send(client, pod("b", "resolved"), pod("c", "resolved"))

    assert statuses() == ["resolved"]


def test_a_resolved_alert_with_no_incident_is_ignored(client):
    response = client.post(URL, json=payload(alert(status="resolved")), headers=ADMIN)

    assert response.status_code == 200
    assert response.json()["ignored"] == 1 and not alertmanager_incidents()


def test_an_alert_without_an_alertname_is_ignored_not_fatal(client):
    broken = alert()
    del broken["labels"]["alertname"]

    response = client.post(URL, json=payload(broken, alert("Second")), headers=ADMIN)

    assert response.json()["ignored"] == 1 and response.json()["opened"] == 1


def test_severity_labels_map_to_aegis_severities(client):
    cases = {"critical": "critical", "error": "high", "warning": "medium", "info": "low", "weird": "medium"}
    body = payload(*[alert(f"Sev{n}", labels={"severity": label}) for n, label in enumerate(cases)])

    client.post(URL, json=body, headers=ADMIN)

    by_name = {i["root_cause_key"]: i["severity"] for i in alertmanager_incidents()}
    assert by_name == {f"alertmanager:Sev{n}:payments": sev for n, sev in enumerate(cases.values())}


def test_hostile_text_is_capped_before_it_reaches_incidents(client):
    flood = {"summary": "x" * 5000, "description": "y" * 5000}
    body = payload({**alert(), "annotations": flood, "labels": {"alertname": "A" * 500, "service": "s", **{f"k{n}": "v" * 900 for n in range(60)}}})

    assert client.post(URL, json=body, headers=ADMIN).status_code == 200

    (incident,) = alertmanager_incidents()
    assert len(incident["title"]) <= 200 and len(incident["root_cause_key"]) <= 300
    evidence = incident["data"]["latest_evidence"]
    assert len(evidence["labels"]) <= 20
    assert all(len(v) <= 200 for v in evidence["labels"].values())
    assert len(evidence["annotations"]["description"]) <= 1000


def test_these_incidents_are_not_auto_resolved_by_the_polling_engine(client):
    client.post(URL, json=payload(alert()), headers=ADMIN)
    (opened,) = alertmanager_incidents()
    store.transition_status(opened["id"], "investigating", "open")  # as after an investigation

    for _ in range(control_plane.settings.resolution_cycles + 2):
        control_plane.engine._resolve_missing(set())

    (incident,) = alertmanager_incidents()
    assert incident["status"] == "open"


def test_the_investigation_is_findings_only_and_proposes_no_fix(client):
    client.post(URL, json=payload(alert()), headers=ADMIN)
    (incident,) = alertmanager_incidents()

    result = control_plane.engine.agent.investigate(incident["id"])

    assert result["recommendation"] is None
    assert "Alertmanager" in result["hypothesis"]
    assert store.get_incident(incident["id"])["status"] == "open"


def test_no_automated_fix_can_be_approved_for_them(client):
    client.post(URL, json=payload(alert()), headers=ADMIN)
    (incident,) = alertmanager_incidents()

    approved = client.post(f"/api/incidents/{incident['id']}/approve", json={"recommendation_revision": "0"}, headers=ADMIN)

    assert approved.status_code == 409


def test_it_needs_a_credential_and_the_ingest_permission(client):
    viewer = client.post("/api/principals", json={"name": "view-one", "role": "viewer"}, headers=ADMIN).json()["token"]
    sender = client.post("/api/principals", json={"name": "am-sender", "role": "responder"}, headers=ADMIN).json()["token"]
    try:
        assert client.post(URL, json=payload(alert())).status_code == 401
        assert client.post(URL, json=payload(alert()), headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.post(URL, json=payload(alert()), headers={"Authorization": f"Bearer {viewer}"}).status_code == 403
        assert client.post(URL, json=payload(alert()), headers={"Authorization": f"Bearer {sender}"}).status_code == 200
    finally:
        with store.lock:
            store.db.execute("DELETE FROM principals")
            store.db.commit()


def test_only_responders_and_above_hold_the_ingest_permission():
    assert Permission.INGEST not in ROLE_PERMISSIONS[Role.VIEWER]
    assert Permission.INGEST in ROLE_PERMISSIONS[Role.RESPONDER]


def test_a_malformed_payload_is_rejected(client):
    assert client.post(URL, json={"alerts": "nope"}, headers=ADMIN).status_code == 422
    assert client.post(URL, json={"alerts": [{"labels": "x"}]}, headers=ADMIN).status_code == 422


def test_each_ingest_is_audited(client):
    client.post(URL, json=payload(alert()), headers=ADMIN)

    entries, _ = store.audit_entries(action="alertmanager_ingest", limit=1)

    assert entries[0]["opened"] == 1 and entries[0]["received"] == 1
