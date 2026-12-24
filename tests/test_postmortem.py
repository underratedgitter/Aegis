"""The postmortem is a durable, evidence-backed write-up of a finished incident."""

from fastapi.testclient import TestClient

from aegis.control_plane import app, store
from aegis.postmortem import render_postmortem
from aegis.storage import utc_now


def _finish(incident_id: str, *, root: str = "dependency:inventory") -> dict:
    store.upsert_incident(
        incident_id,
        "Checkout is receiving inventory dependency failures",
        "high",
        root,
        {"rule": "inventory_dependency_errors", "value": 1.2},
    )
    store.merge_incident(
        incident_id,
        {
            "investigation": {
                "mode": "local_fallback",
                "hypothesis": "Inventory is failing, so checkout errors at its dependency boundary.",
                "confidence": "high",
                "evidence": [
                    {
                        "source": "prometheus",
                        "label": "inventory_dependency_errors",
                        "detail": "value=1.2 query=demo",
                    },
                    {
                        "source": "incident_memory",
                        "label": "inc-past (2026-11-20T00:00:00+00:00)",
                        "detail": "Previous occurrence used clear_fault on inventory; verification=verified.",
                    },
                ],
                "recommendation": {
                    "action": "clear_fault",
                    "target": "inventory",
                    "parameters": {"fault": "dependency"},
                    "reason": "Clear the injected dependency fault.",
                },
                "next_checks": ["Confirm the dependency error rate returns below threshold"],
                "tools_used": ["get_current_metrics", "find_similar_incidents"],
            },
            "recommendation": {
                "action": "clear_fault",
                "target": "inventory",
                "parameters": {"fault": "dependency"},
                "reason": "Clear the injected dependency fault.",
            },
            "approval": {"approver": "demo-operator", "approved_at": utc_now()},
            "remediation": {
                "action": "clear_fault",
                "target": "inventory",
                "approver": "demo-operator",
                "at": utc_now(),
                "attempts": 1,
                "verification": {"state": "verified", "window_seconds": 180, "readings": []},
            },
        },
    )
    store.add_event(incident_id, "detected", "Incident detected", {})
    store.add_event(incident_id, "remediation_verified", "Fix verified", {})
    store.update_incident(incident_id, status="resolved", resolved_at=utc_now())
    return store.get_incident(incident_id)


def test_postmortem_includes_the_timeline_evidence_and_outcome():
    incident = _finish("inc-postmortem-render")
    markdown = render_postmortem(
        incident, store.events(incident["id"]), store.executions(incident["id"])
    )

    assert markdown.startswith("# Postmortem:")
    assert "`dependency:inventory`" in markdown
    assert "Inventory is failing" in markdown
    assert "inventory_dependency_errors" in markdown
    assert "Incident detected" in markdown
    assert "clear_fault" in markdown
    assert "demo-operator" in markdown
    assert "**verified**" in markdown
    assert "Confirm the dependency error rate" in markdown


def test_postmortem_names_the_approved_action_rather_than_the_latest_proposal():
    incident = _finish("inc-postmortem-approved")
    approved = {"action": "scale_simulation", "target": "checkout", "parameters": {"replicas": 3}}
    incident["data"]["approval"]["recommendation"] = approved

    markdown = render_postmortem(incident, [])

    line = next(line for line in markdown.splitlines() if "demo-operator" in line and "pproved" in line)
    assert all(part in line for part in ("scale_simulation", "checkout", "replicas", "3"))


def test_postmortem_shows_where_the_approved_action_went():
    incident = _finish("inc-postmortem-destination")
    incident["data"]["approval"]["recommendation"] = {
        "action": "restart_deployment",
        "target": "payments",
        "parameters": {},
        "destination": {"cluster": "https://cluster.example", "namespace": "shop", "deployment": "payments-api"},
    }

    markdown = render_postmortem(incident, [])

    line = next(line for line in markdown.splitlines() if "demo-operator" in line and "pproved" in line)
    assert all(part in line for part in ("https://cluster.example", "shop", "payments-api"))


def test_postmortem_shows_no_duration_when_the_timestamps_cannot_be_compared():
    incident = {
        "id": "inc-mixed-zones",
        "title": "Imported incident",
        "first_seen": "2026-01-01T00:00:00",
        "resolved_at": "2026-01-01T00:01:00+00:00",
    }

    markdown = render_postmortem(incident, [])

    assert "| Duration | — |" in markdown


def test_postmortem_quotes_manual_resolution_notes():
    incident = _finish("inc-postmortem-manual")
    store.merge_incident(
        incident["id"],
        {
            "resolution": {
                "approver": "demo-operator",
                "note": "Cleared the fault by hand.",
                "resolved_at": utc_now(),
            }
        },
    )

    markdown = render_postmortem(
        store.get_incident(incident["id"]), store.events(incident["id"])
    )

    assert "Resolved manually by **demo-operator**" in markdown
    assert "> Cleared the fault by hand." in markdown


def test_incident_detail_includes_finished_incidents_with_the_same_root():
    old = _finish("inc-similar-old", root="service:similar-test")
    current, _ = store.upsert_incident(
        "inc-similar-current", "current", "high", "service:similar-test", {"value": 1}
    )
    other, _ = store.upsert_incident(
        "inc-similar-other", "other", "high", "service:other", {"value": 1}
    )

    body = TestClient(app).get(f"/api/incidents/{current['id']}").json()
    ids = [item["id"] for item in body["similar_incidents"]]

    assert old["id"] in ids
    assert other["id"] not in ids


def test_postmortem_endpoint_is_available_only_after_resolution():
    client = TestClient(app)
    active, _ = store.upsert_incident(
        "inc-postmortem-active", "Still firing", "high", "service:checkout", {"value": 1}
    )
    assert client.get(f"/api/incidents/{active['id']}/postmortem").status_code == 409

    incident = _finish("inc-postmortem-download")
    response = client.get(f"/api/incidents/{incident['id']}/postmortem")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/markdown")
    assert "attachment" in response.headers["content-disposition"]
    assert "# Postmortem:" in response.text
