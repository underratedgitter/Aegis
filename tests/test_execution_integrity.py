"""What runs is what was reviewed: its version, values, destination, and the one reservation that may send it."""

import dataclasses
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from approvals import approve_for_claim, reserve
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.control_plane import app
from aegis.remediation import RemediationExecutor, reviewable_recommendation

CLEAR_LATENCY = {
    "action": "clear_fault", "target": "checkout", "parameters": {"fault": "latency"}, "reason": "p95 is high",
}
CLEAR_INVENTORY = {**CLEAR_LATENCY, "target": "inventory"}
SCALE = {**CLEAR_LATENCY, "action": "scale_simulation", "parameters": {}}


def investigation(recommendation):
    return {"mode": "local_fallback", "hypothesis": "h", "confidence": "low", "recommendation": recommendation}


@pytest.fixture
def replica(make_store, monkeypatch):
    """Point the API at a store and executor of its own, as one replica of the control plane."""
    executors = []

    def start(**settings):
        store = make_store(signal_event_interval=0)
        live = dataclasses.replace(
            control_plane.settings,
            **{
                "service_key": "test-key",
                "remediation_verify_seconds": 0,
                "remediation_max_attempts": 1,
                "remediation_max_per_window": 50,
                **settings,
            },
        )
        executor = RemediationExecutor(live, store, audit=control_plane._audit)
        executors.append(executor)
        monkeypatch.setattr(control_plane, "store", store)
        monkeypatch.setattr(control_plane, "remediation", executor)
        return store

    yield start
    for executor in executors:
        executor.close()


@pytest.fixture
def store(replica):
    return replica()


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def target(monkeypatch):
    """The services' admin APIs: records each call, and fails the next ones with `failures`."""

    target = SimpleNamespace(calls=[], failures=[])

    def post(self, url, json=None, headers=None):
        target.calls.append((url, json))
        if target.failures:
            raise target.failures.pop(0)
        return httpx.Response(200, json={"ok": True}, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.Client, "post", post)
    return target


class Signals:
    """Telemetry whose every signal reads `value`; None is a backend that cannot be read."""

    def __init__(self, value):
        self.value = value

    def prometheus_query(self, query):
        return {"value": self.value, "error": "unreachable" if self.value is None else None}


def shown(client, incident_id="inc-1"):
    response = client.get(f"/api/incidents/{incident_id}")
    assert response.status_code == 200, response.text
    return response.json()


def propose(store, recommendation=CLEAR_LATENCY, incident_id="inc-1"):
    store.upsert_incident(incident_id, "Slow", "high", f"service:{incident_id}", {"rule": "checkout_p95_latency"})
    store.record_investigation(incident_id, investigation(recommendation))


def approve(client, incident_id="inc-1"):
    revision = shown(client, incident_id)["recommendation_revision"]
    response = client.post(
        f"/api/incidents/{incident_id}/approve", json={"approver": "op", "recommendation_revision": revision}
    )
    assert response.status_code == 200, response.text
    return response.json()


def execute(client, revision, incident_id="inc-1"):
    return client.post(
        f"/api/incidents/{incident_id}/execute", json={"approver": "op", "recommendation_revision": revision}
    )


def age_executions(store, seconds=600):
    old = (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()
    store.db.execute("UPDATE remediation_executions SET started_at = ?", (old,))
    store.db.execute("UPDATE remediation_executions SET finished_at = ? WHERE finished_at IS NOT NULL", (old,))
    store.db.commit()


def cutoff(seconds=300):
    return (datetime.now(UTC) - timedelta(seconds=seconds)).isoformat()


class TestReservation:
    """Finding 1: one step reserves the fix, and only its owner sends it."""

    @pytest.fixture
    def takeover(self, store, make_store, monkeypatch):
        """Run a failover on another connection while this replica is just before or after its reservation."""
        other = make_store(signal_event_interval=0)

        def arrange(moment):
            real = store.claim_execution

            def claim(*args, **kwargs):
                claimed = real(*args, **kwargs) if moment == "after" else None
                if moment == "after":
                    age_executions(other)
                other.recover_interrupted_executions(stale_before=cutoff())
                other.record_investigation("inc-1", investigation(None))
                return claimed or real(*args, **kwargs)

            monkeypatch.setattr(store, "claim_execution", claim)

        return arrange

    @pytest.mark.parametrize("moment", ["before", "after"])
    def test_a_fix_withdrawn_during_failover_is_not_sent(self, client, store, target, takeover, moment):
        propose(store)
        revision = approve(client)["approved_revision"]
        target.failures = [httpx.ConnectError("refused")]
        assert execute(client, revision).status_code == 502
        age_executions(store)
        target.calls.clear()
        takeover(moment)

        response = execute(client, revision)

        assert response.status_code == 409
        assert target.calls == []
        incident = shown(client)
        assert incident["status"] == "open"
        assert "approval_withdrawn" in [event["kind"] for event in incident["events"]]

    def test_a_crash_that_left_no_execution_row_does_not_leave_the_incident_stuck(self, client, store):
        propose(store)
        approve(client)
        store.merge_incident("inc-1", status="executing")

        assert store.recover_interrupted_executions(stale_before=cutoff()) == ["inc-1"]

        assert shown(client)["status"] == "approved"

    def test_a_result_that_arrives_after_a_takeover_does_not_replace_the_newer_run(self, client, store, make_store, monkeypatch):
        """The first run is taken over while its request is in flight, and the fix is run again."""
        other = make_store(signal_event_interval=0)
        propose(store)
        revision = approve(client)["approved_revision"]
        newer = RemediationExecutor(control_plane.remediation.settings, other)
        newer.telemetry = Signals(99.0)
        sent = []

        def post(self, url, json=None, headers=None):
            sent.append(url)
            if len(sent) == 1:
                age_executions(other)
                assert other.recover_interrupted_executions(stale_before=cutoff()) == ["inc-1"]
                assert newer.execute("inc-1", "bea", revision)["status"] == "executed"
                raise httpx.ConnectError("refused")
            return httpx.Response(200, json={"ok": True}, request=httpx.Request("POST", url))

        monkeypatch.setattr(httpx.Client, "post", post)

        execute(client, revision)
        newer.close()

        incident = shown(client)
        assert incident["status"] == "open"
        assert incident["data"]["remediation"]["approver"] == "bea"
        [row] = store.executions("inc-1")
        assert row["state"] == "succeeded"
        assert len(sent) == 2

    def test_the_leader_recovers_stale_executions_and_leaves_running_ones(self, client, store):
        for incident_id in ("inc-1", "inc-2"):
            approval = approve_for_claim(store, incident_id)
            reserve(store, incident_id, incident_id, target=incident_id, approval=approval)
            if incident_id == "inc-1":
                age_executions(store, 3600)

        control_plane.engine._on_lead()

        assert shown(client, "inc-1")["status"] == "approved"
        assert shown(client, "inc-2")["status"] == "executing"


class TestUnverifiableApprovals:
    """Finding 2: an approval from before the reviewed version was recorded goes back to review."""

    LEGACY = {  # noqa: RUF012
        "no snapshot": {"approver": "op", "approved_at": "2026-01-01T00:00:00+00:00"},
        "snapshot without its version": {
            "approver": "op", "approved_at": "2026-01-01T00:00:00+00:00", "recommendation": CLEAR_LATENCY,
        },
    }

    @pytest.mark.parametrize("legacy", LEGACY)
    def test_it_is_not_executed_even_with_the_current_version(self, client, store, target, legacy):
        propose(store)
        store.merge_incident("inc-1", {"approval": self.LEGACY[legacy]}, status="approved")
        assert shown(client)["approved_revision"] is None

        response = execute(client, shown(client)["recommendation_revision"])

        assert response.status_code == 409
        assert "review it again" in response.json()["detail"]
        assert target.calls == []
        incident = shown(client)
        assert incident["status"] == "recommendation_pending"
        assert incident["data"]["approval"] is None
        assert incident["events"][-1]["kind"] == "approval_withdrawn"
        assert incident["events"][-1]["data"]["approval"] == self.LEGACY[legacy]
        approve(client)

    def test_the_control_plane_returns_it_to_review_by_itself(self, client, store, monkeypatch):
        """At startup, or on becoming the leader when replicas share the database."""
        for part in (control_plane.engine, control_plane.telemetry, control_plane.remediation, store):
            for method in ("start", "stop", "close"):
                monkeypatch.setattr(part, method, lambda: None, raising=False)
        propose(store)
        propose(store, incident_id="inc-2")
        store.merge_incident("inc-1", {"approval": self.LEGACY["no snapshot"]}, status="approved")
        approve(client, "inc-2")

        with client:
            if store.shared:
                control_plane.engine._on_promoted()

        assert [shown(client, i)["status"] for i in ("inc-1", "inc-2")] == ["recommendation_pending", "approved"]
        assert "review it again" in shown(client)["events"][-1]["message"]

    @pytest.mark.parametrize("signal", [None, 99.0, 0.0])
    def test_an_attempt_with_an_unknown_outcome_is_checked_before_a_newly_approved_fix(
        self, client, store, target, signal
    ):
        propose(store)
        target.failures = [httpx.ReadTimeout("no answer")]
        assert execute(client, approve(client)["approved_revision"]).status_code == 502
        store.record_investigation("inc-1", investigation(CLEAR_INVENTORY))
        revision = approve(client)["approved_revision"]
        target.calls.clear()
        control_plane.remediation.telemetry = Signals(signal)

        response = execute(client, revision)

        if signal is None:
            assert response.status_code == 409
            assert "may have been applied" in response.json()["detail"]
            assert target.calls == []
        elif signal:
            assert response.json()["status"] == "executed"
            assert len(target.calls) == 1
        else:
            assert response.json()["status"] == "already_executed"
            assert response.json()["target"] == "checkout"
            assert target.calls == []


class TestDestination:
    """Finding 3: the real address is part of what is approved."""

    def test_an_address_changed_since_the_approval_needs_a_new_review(self, client, replica, target):
        store = replica(inventory_url="http://inventory-a:8002")
        propose(store, CLEAR_INVENTORY)
        approved = approve(client)
        replica(inventory_url="http://inventory-b:8002")

        response = execute(client, approved["approved_revision"])

        assert response.status_code == 409
        assert "review it again" in response.json()["detail"]
        assert target.calls == []
        incident = shown(client)
        assert incident["status"] == "recommendation_pending"
        assert incident["recommendation_revision"] != approved["approved_revision"]
        assert execute(client, approve(client)["approved_revision"]).status_code == 200
        assert [url for url, _ in target.calls] == ["http://inventory-b:8002/admin/faults/clear"]

    def test_it_is_shown_without_credentials(self, client, replica, target):
        store = replica(inventory_url="http://admin:hunter2@inventory:8002/base/")
        propose(store, CLEAR_INVENTORY)

        approved = approve(client)

        shown_url = "http://inventory:8002/base/admin/faults/clear"
        incident = shown(client)
        assert incident["data"]["recommendation"]["destination"] == {"url": shown_url}
        assert incident["data"]["approval"]["recommendation"]["destination"] == {"url": shown_url}
        assert execute(client, approved["approved_revision"]).status_code == 200
        assert "hunter2" not in client.get("/api/incidents/inc-1").text

    def test_an_address_that_would_hide_part_of_the_destination_is_refused(self, client, replica, target):
        store = replica(inventory_url="http://inventory:8002/?token=hunter2")
        propose(store, CLEAR_INVENTORY)
        incident = shown(client)

        response = client.post(
            "/api/incidents/inc-1/approve",
            json={"approver": "op", "recommendation_revision": incident["recommendation_revision"]},
        )

        assert "destination" not in incident["data"]["recommendation"]
        assert response.status_code == 400
        assert shown(client)["status"] == "recommendation_pending"
        assert "must not contain a query or fragment" in response.json()["detail"]
        assert "hunter2" not in response.text

    def test_a_destination_the_investigation_claims_is_ignored(self, store):
        claimed = {**CLEAR_INVENTORY, "destination": {"url": "http://elsewhere/"}}

        settings = control_plane.remediation.settings
        assert reviewable_recommendation(claimed, settings) == reviewable_recommendation(CLEAR_INVENTORY, settings)


class TestValues:
    """Finding 4: every value that will be used is filled in and shown."""

    def test_a_default_is_filled_in_before_it_is_reviewed(self, client, store, target):
        propose(store, SCALE)

        incident = shown(client)
        [listed] = client.get("/api/incidents").json()["incidents"]

        assert incident["data"]["recommendation"]["parameters"] == {"replicas": 2}
        assert listed["data"]["recommendation"]["parameters"] == {"replicas": 2}
        assert listed["recommendation_revision"] == incident["recommendation_revision"]
        assert execute(client, approve(client)["approved_revision"]).status_code == 200
        assert [body for _, body in target.calls] == [{"replicas": 2}]


class TestAudit:
    """Finding 5: the audit log names each approved incident and version."""

    def entries(self, client):
        return client.get("/api/audit", params={"action": "approve"}).json()["entries"]

    def test_a_single_approval(self, client, store):
        propose(store)
        approved = approve(client)

        [entry] = self.entries(client)

        assert entry["incident_id"] == "inc-1"
        assert entry["recommendation_revision"] == approved["approved_revision"]
        assert entry["actor_verified"] is False

    def test_a_batch_approval(self, client, store):
        for incident_id in ("inc-1", "inc-2", "inc-3"):
            propose(store, incident_id=incident_id)
        revisions = {i: shown(client, i)["recommendation_revision"] for i in ("inc-1", "inc-2")}
        incidents = [{"id": i, "recommendation_revision": revision} for i, revision in revisions.items()]
        stale = {"id": "inc-3", "recommendation_revision": "stale"}

        response = client.post(
            "/api/incidents/batch/approve", json={"approver": "op", "incidents": [*incidents, stale]}
        )

        assert response.json()["count"] == 2
        assert {e["incident_id"]: e["recommendation_revision"] for e in self.entries(client)} == revisions


class TestTwoConnections:
    """Finding 6: a read-modify-write is atomic between connections on both backends."""

    def test_a_proposal_from_another_connection_cannot_land_inside_an_approval(self, make_store):
        first, second = make_store(), make_store()
        propose(first)
        writer = threading.Thread(
            target=lambda: second.record_investigation("inc-1", investigation(CLEAR_INVENTORY))
        )

        def while_reading(_):
            writer.start()
            writer.join(timeout=0.5)
            return True

        first.merge_incident("inc-1", {"approval": None, "x": 1}, status="recommendation_pending", only_if=while_reading)
        writer.join(timeout=15)

        data = first.get_incident("inc-1")["data"]
        assert data["recommendation"] == CLEAR_INVENTORY
        assert data["x"] == 1


class TestExecuteNamesTheVersion:
    """Finding 7: executing names the reviewed version, and it is checked first."""

    def test_it_is_required(self, client, store, target):
        propose(store)
        approve(client)

        assert client.post("/api/incidents/inc-1/execute", json={"approver": "op"}).status_code == 422
        assert target.calls == []

    def test_an_old_request_does_not_run_a_newer_approval(self, client, store, target):
        propose(store)
        first = approve(client)["approved_revision"]
        store.record_investigation("inc-1", investigation(CLEAR_INVENTORY))
        second = approve(client)["approved_revision"]

        assert execute(client, first).status_code == 409
        assert target.calls == []
        assert execute(client, second).status_code == 200

    def test_the_wrong_version_is_refused_after_the_fix_ran(self, client, store, target):
        propose(store)
        revision = approve(client)["approved_revision"]
        assert execute(client, revision).json()["status"] == "executed"

        wrong = execute(client, "another-version")

        assert wrong.status_code == 409
        assert "not the one you reviewed" in wrong.json()["detail"]
        assert execute(client, revision).json()["status"] == "already_executed"
        assert len(target.calls) == 1
