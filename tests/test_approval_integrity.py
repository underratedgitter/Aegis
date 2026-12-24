"""An approval covers exactly the recommendation a person reviewed, and nothing else runs under it."""

import dataclasses
import json
import threading

import httpx
import pytest
from approvals import approval_of, finish, reserve, reviewed, revision_of, run
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.control_plane import app
from aegis.models import ExecutionState, recommendation_revision
from aegis.remediation import RemediationError, RemediationExecutor
from aegis.settings import Settings

REVIEWED = reviewed(
    {"action": "clear_fault", "target": "checkout", "parameters": {"fault": "latency"}, "reason": "p95 is high"}
)
OTHER_TARGET = reviewed({**REVIEWED, "target": "inventory"})
CHANGES = {
    "action": reviewed({**REVIEWED, "action": "scale_simulation", "parameters": {"replicas": 2}}),
    "target": OTHER_TARGET,
    "parameters": {**REVIEWED, "parameters": {"fault": "errors"}},
}


def investigation(recommendation):
    return {"mode": "local_fallback", "hypothesis": "h", "confidence": "low", "recommendation": recommendation}


def pending(store, incident_id, recommendation=REVIEWED):
    store.upsert_incident(incident_id, f"Incident {incident_id}", "high", f"service:{incident_id}", {"n": 0})
    store.record_investigation(incident_id, investigation(recommendation))
    return {"id": incident_id, "recommendation_revision": recommendation_revision(recommendation)}


def approve_in(store, incident_id, recommendation=REVIEWED):
    pending(store, incident_id, recommendation)
    store.merge_incident(incident_id, {"approval": approval_of(recommendation)}, status="approved")


def kinds(store, incident_id):
    return [event["kind"] for event in store.events(incident_id)]


@pytest.fixture
def client(monkeypatch, store):
    """The API on a store of its own, so every case runs on SQLite and on PostgreSQL."""
    monkeypatch.setattr(control_plane, "store", store)
    monkeypatch.setattr(control_plane.remediation, "store", store)
    live = dataclasses.replace(
        control_plane.remediation.settings,
        service_key="test-key",
        remediation_verify_seconds=0,
        remediation_max_attempts=1,
        remediation_max_per_window=50,
    )
    monkeypatch.setattr(control_plane.remediation, "settings", live)
    return TestClient(app)


@pytest.fixture
def calls(monkeypatch):
    sent = []

    def post(url, json, headers=None):
        sent.append((url, json))
        return httpx.Response(200, json={"ok": True}, request=httpx.Request("POST", url))

    monkeypatch.setattr(control_plane.remediation._client, "post", post)
    return sent


def approve(client, entry, **body):
    return client.post(
        f"/api/incidents/{entry['id']}/approve",
        json={"approver": "op", "recommendation_revision": entry["recommendation_revision"], **body},
    )


class TestRevision:
    @pytest.mark.parametrize("change", CHANGES)
    def test_it_changes_with_what_would_run(self, change):
        assert recommendation_revision(CHANGES[change]) != recommendation_revision(REVIEWED)

    def test_it_ignores_wording_and_key_order(self):
        reworded = dict(reversed(list({**REVIEWED, "reason": "said differently"}.items())))

        assert recommendation_revision(reworded) == recommendation_revision(REVIEWED)

    def test_there_is_none_without_a_recommendation(self):
        assert recommendation_revision(None) is None


class TestSingleApproval:
    def test_the_reviewed_recommendation_is_what_gets_approved(self, client, store):
        pending(store, "inc-int-ok")
        shown = client.get("/api/incidents/inc-int-ok").json()

        response = approve(client, shown)

        assert response.status_code == 200, response.text
        body = response.json()
        assert body["data"]["approval"]["recommendation"] == shown["data"]["recommendation"]
        assert body["approved_revision"] == shown["recommendation_revision"]
        assert shown["approved_revision"] is None

    @pytest.mark.parametrize("change", CHANGES)
    def test_a_recommendation_that_changed_after_the_review_is_refused(self, client, store, change):
        entry = pending(store, f"inc-int-changed-{change}")
        store.record_investigation(entry["id"], investigation(CHANGES[change]))

        response = approve(client, entry)

        assert response.status_code == 409
        assert "review it again" in response.json()["detail"]
        incident = store.get_incident(entry["id"])
        assert incident["status"] == "recommendation_pending"
        assert "approval" not in incident["data"]
        assert "approval" not in kinds(store, entry["id"])

    @pytest.mark.parametrize("change", CHANGES)
    def test_an_investigation_finishing_while_the_approval_is_written_is_refused(self, client, store, monkeypatch, change):
        entry = pending(store, f"inc-int-race-{change}")
        real_get = store.get_incident

        def get_then_investigate(incident_id):
            snapshot = real_get(incident_id)
            monkeypatch.setattr(store, "get_incident", real_get)
            store.record_investigation(incident_id, investigation(CHANGES[change]))
            return snapshot

        monkeypatch.setattr(store, "get_incident", get_then_investigate)

        response = approve(client, entry)

        assert response.status_code == 409
        assert "review it again" in response.json()["detail"]
        assert real_get(entry["id"])["status"] == "recommendation_pending"

    def test_new_evidence_and_a_reworded_reason_do_not_need_a_new_review(self, client, store):
        entry = pending(store, "inc-int-evidence")
        store.upsert_incident("x", "t", "high", "service:inc-int-evidence", {"n": 1})
        store.record_investigation(entry["id"], investigation({**REVIEWED, "reason": "other words"}))

        assert approve(client, entry).status_code == 200
        assert [e["n"] for e in store.get_incident(entry["id"])["data"]["evidence"]] == [0, 1]

    @pytest.mark.parametrize("revision", [None, "", "x" * 65])
    def test_the_revision_is_required(self, client, store, revision):
        entry = pending(store, "inc-int-required")

        assert approve(client, entry, recommendation_revision=revision).status_code == 422
        missing = client.post(f"/api/incidents/{entry['id']}/approve", json={"approver": "op"})

        assert missing.status_code == 422
        assert store.get_incident(entry["id"])["status"] == "recommendation_pending"


class TestApprovedSnapshot:
    def test_a_different_proposal_withdraws_the_approval_and_keeps_its_record(self, client, store, calls):
        entry = pending(store, "inc-int-withdraw")
        approval = approve(client, entry).json()["data"]["approval"]

        store.record_investigation(entry["id"], investigation(OTHER_TARGET))

        shown = client.get(f"/api/incidents/{entry['id']}").json()
        assert shown["status"] == "recommendation_pending"
        assert shown["data"]["recommendation"] == OTHER_TARGET
        assert shown["data"]["approval"] is None
        assert shown["approved_revision"] is None
        withdrawn = shown["events"][-1]
        assert withdrawn["kind"] == "approval_withdrawn"
        assert withdrawn["data"] == {"approval": approval, "recommendation": OTHER_TARGET}
        url = f"/api/incidents/{entry['id']}/execute"
        old = {"approver": "op", "recommendation_revision": entry["recommendation_revision"]}
        refused = client.post(url, json=old)
        assert refused.status_code == 409
        assert calls == []

        assert approve(client, shown).status_code == 200
        new = {"approver": "op", "recommendation_revision": shown["recommendation_revision"]}
        assert client.post(url, json=new).status_code == 200
        [(sent_to, _)] = calls
        assert sent_to.startswith(control_plane.remediation.settings.inventory_url)

    def test_executing_with_the_revision_of_another_action_is_refused_and_audited(self, client, store, calls):
        entry = pending(store, "inc-int-stale-execute")
        approve(client, entry)
        url = f"/api/incidents/{entry['id']}/execute"

        stale = client.post(
            url, json={"approver": "op", "recommendation_revision": recommendation_revision(OTHER_TARGET)}
        )

        assert stale.status_code == 409
        assert "not the one you reviewed" in stale.json()["detail"]
        assert calls == []
        [audited] = client.get(
            "/api/audit", params={"incident_id": entry["id"], "action": "execute_refused"}
        ).json()["entries"]
        assert "not the one you reviewed" in audited["reason"]
        current = {"approver": "op", "recommendation_revision": entry["recommendation_revision"]}
        assert client.post(url, json=current).status_code == 200
        assert len(calls) == 1


class TestBatchApproval:
    def batch(self, client, entries):
        return client.post("/api/incidents/batch/approve", json={"approver": "op", "incidents": entries})

    def test_the_list_carries_what_a_batch_review_needs(self, client, store):
        entry = pending(store, "inc-int-list")

        listed = client.get("/api/incidents", params={"search": "inc-int-list"}).json()["incidents"]

        [row] = [i for i in listed if i["id"] == entry["id"]]
        assert row["data"]["recommendation"] == REVIEWED
        assert row["recommendation_revision"] == entry["recommendation_revision"]

    def test_an_incident_that_arrives_after_the_review_is_not_approved(self, client, store):
        entry = pending(store, "inc-int-listed")
        pending(store, "inc-int-arrival")

        response = self.batch(client, [entry])

        assert response.json() == {"approved": [entry["id"]], "count": 1, "skipped": []}
        assert store.get_incident("inc-int-arrival")["status"] == "recommendation_pending"

    def test_changed_entries_are_reported_and_the_rest_approved(self, client, store):
        good = pending(store, "inc-int-good")
        changed = pending(store, "inc-int-moved")
        store.record_investigation(changed["id"], investigation(OTHER_TARGET))
        done = pending(store, "inc-int-done")
        store.merge_incident(done["id"], status="resolved")
        missing = {"id": "inc-int-missing", "recommendation_revision": "0"}

        body = self.batch(client, [good, changed, done, missing]).json()

        assert body["approved"] == [good["id"]]
        assert body["count"] == 1
        reasons = {entry["id"]: entry["reason"] for entry in body["skipped"]}
        moved_reason = reasons.pop(changed["id"])
        assert "review it again" in moved_reason
        assert reasons == {
            done["id"]: "Incident has no pending recommendation",
            missing["id"]: "Incident not found",
        }
        assert store.get_incident(changed["id"])["status"] == "recommendation_pending"

    def test_more_than_200_listed_incidents_while_another_arrives(self, client, store, monkeypatch):
        entries = [pending(store, f"inc-int-many-{n}") for n in range(205)]
        real_merge = store.merge_incident

        def merge_then_arrive(*args, **kwargs):
            monkeypatch.setattr(store, "merge_incident", real_merge)
            result = real_merge(*args, **kwargs)
            pending(store, "inc-int-many-late")
            return result

        monkeypatch.setattr(store, "merge_incident", merge_then_arrive)

        body = self.batch(client, entries).json()

        assert body["approved"] == [entry["id"] for entry in entries]
        assert body["skipped"] == []
        assert store.get_incident("inc-int-many-late")["status"] == "recommendation_pending"

    def test_the_largest_batch_fits_the_body_limit(self):
        entries = [
            {"id": f"inc-{n:012d}", "recommendation_revision": recommendation_revision(REVIEWED)} for n in range(500)
        ]

        body = json.dumps({"approver": "a" * 80, "incidents": entries})

        assert len(body) < Settings().max_body_bytes

    @pytest.mark.parametrize("count", [0, 501])
    def test_the_list_must_name_1_to_500_incidents(self, client, count):
        entries = [{"id": f"inc-none-{n}", "recommendation_revision": "0"} for n in range(count)]

        assert self.batch(client, entries).status_code == 422

    def test_a_batch_without_a_list_or_with_a_repeated_incident_is_refused(self, client, store):
        entry = pending(store, "inc-int-twice")

        assert client.post("/api/incidents/batch/approve", json={"approver": "op"}).status_code == 422
        assert self.batch(client, [entry, entry]).status_code == 422
        assert store.get_incident(entry["id"])["status"] == "recommendation_pending"


class TestStorage:
    """The same rules on SQLite and PostgreSQL."""

    def test_the_summary_revision_matches_the_stored_recommendation(self, store):
        odd = {**REVIEWED, "parameters": {"share": 1.0, "big": 1e20, "name": "é", "nested": {"b": 1, "a": [True, None]}}}
        entry = pending(store, "inc-1", odd)

        [row] = store.query_incidents()[0]

        assert recommendation_revision(row["data"]["recommendation"]) == entry["recommendation_revision"]
        assert row["data"]["recommendation"] == odd

    def test_the_summary_leaves_out_a_recommendation_nobody_can_approve(self, store):
        approve_in(store, "inc-1")

        [row] = store.query_incidents()[0]

        assert "recommendation" not in row["data"]
        assert "recommendation_revision" not in row

    def test_a_refused_condition_changes_nothing_and_adds_no_event(self, store):
        pending(store, "inc-1")
        before = store.get_incident("inc-1")
        event = ("approval", "m", {})

        refused = store.merge_incident("inc-1", {"x": 1}, status="approved", only_if=lambda _: False, event=event)

        assert refused is None
        assert store.get_incident("inc-1") == before
        assert "approval" not in kinds(store, "inc-1")

        assert store.merge_incident("inc-1", {"x": 1}, only_if=lambda now: now == before, event=event)
        assert kinds(store, "inc-1")[-1] == "approval"

    @pytest.mark.parametrize(("proposal", "status"), [(OTHER_TARGET, "recommendation_pending"), (None, "open")])
    def test_a_different_proposal_withdraws_an_approval(self, store, proposal, status):
        approve_in(store, "inc-1")

        store.record_investigation("inc-1", investigation(proposal))

        incident = store.get_incident("inc-1")
        assert incident["status"] == status
        assert incident["data"]["approval"] is None
        assert incident["data"]["recommendation"] == proposal
        assert store.events("inc-1")[-1]["data"]["approval"] == approval_of(REVIEWED)

    def test_the_same_proposal_keeps_the_approval_untouched(self, store):
        approve_in(store, "inc-1")

        store.record_investigation("inc-1", investigation({**REVIEWED, "reason": "other words"}))

        incident = store.get_incident("inc-1")
        assert incident["status"] == "approved"
        assert incident["data"]["approval"] == approval_of(REVIEWED)
        assert "approval_withdrawn" not in kinds(store, "inc-1")

    @pytest.mark.parametrize("status", ["executing", "resolved"])
    def test_a_proposal_does_not_move_an_executing_or_finished_incident(self, store, status):
        approve_in(store, "inc-1")
        store.merge_incident("inc-1", status=status)

        store.record_investigation("inc-1", investigation(OTHER_TARGET))

        incident = store.get_incident("inc-1")
        assert incident["status"] == status
        assert incident["data"]["approval"] == approval_of(REVIEWED)

    @pytest.mark.parametrize(
        ("proposal", "status"), [(REVIEWED, "approved"), (OTHER_TARGET, "recommendation_pending"), (None, "open")]
    )
    @pytest.mark.parametrize("release", ["finish_execution", "recover_interrupted_executions"])
    def test_an_execution_that_did_not_complete_rechecks_the_approval(self, store, release, proposal, status):
        approve_in(store, "inc-1")
        approval = store.get_incident("inc-1")["data"]["approval"]
        assert reserve(store, approval=approval)[0] == "claimed"
        store.record_investigation("inc-1", investigation(proposal))

        if release == "finish_execution":
            assert finish(store, "k1", ExecutionState.FAILED, 1, {})
        else:
            assert store.recover_interrupted_executions() == ["inc-1"]

        assert store.get_incident("inc-1")["status"] == status
        assert ("approval_withdrawn" in kinds(store, "inc-1")) is (status != "approved")

    def test_only_an_executing_incident_is_released(self, store):
        reserve(store)
        pending(store, "inc-1")
        store.merge_incident("inc-1", status="recommendation_pending")

        assert finish(store, "k1", ExecutionState.FAILED, 1, {})

        assert store.get_incident("inc-1")["status"] == "recommendation_pending"

    def test_an_approval_racing_an_investigation_never_covers_the_other_action(self, make_store):
        """Whoever writes first, no approval of the reviewed action survives another proposal."""
        first, second = make_store(), make_store()
        for n in range(15):
            entry = pending(first, f"inc-{n}")
            barrier = threading.Barrier(2)

            def investigate(incident_id=entry["id"], barrier=barrier):
                barrier.wait(timeout=10)
                second.record_investigation(incident_id, investigation(OTHER_TARGET))

            thread = threading.Thread(target=investigate)
            thread.start()
            barrier.wait(timeout=10)
            first.merge_incident(
                entry["id"],
                {"approval": approval_of(REVIEWED)},
                status="approved",
                only_if_status={"recommendation_pending"},
                only_if=lambda now: recommendation_revision(now["data"]["recommendation"])
                == recommendation_revision(REVIEWED),
            )
            thread.join(timeout=10)

            incident = first.get_incident(entry["id"])
            assert incident["status"] == "recommendation_pending"
            assert not incident["data"].get("approval")

    def test_a_status_change_waits_for_a_merge_that_already_read_the_row(self, make_store):
        """`transition_status` takes no advisory lock, so the merge must hold the row itself."""
        first, second = make_store(), make_store()
        if not first.shared:
            pytest.skip("needs PostgreSQL's row locks")
        pending(first, "inc-1")
        moved = []
        mover = threading.Thread(
            target=lambda: moved.append(second.transition_status("inc-1", "recommendation_pending", "closed"))
        )

        def while_locked(_):
            mover.start()
            mover.join(timeout=0.5)
            return True

        assert first.merge_incident("inc-1", status="approved", only_if=while_locked)
        mover.join(timeout=10)

        assert moved == [False]
        assert first.get_incident("inc-1")["status"] == "approved"


class TestExecutor:
    @pytest.fixture
    def executor(self, store):
        settings = Settings(service_key="k", remediation_max_attempts=1, remediation_verify_seconds=0)
        executor = RemediationExecutor(settings, store)
        yield executor
        executor.close()

    def test_an_approval_replaced_before_the_claim_does_not_run_the_old_action(self, store, executor, monkeypatch):
        approve_in(store, "inc-1")
        sent = []
        monkeypatch.setattr(executor._client, "post", lambda url, **_: sent.append(url))
        revision = revision_of(store, "inc-1")
        real_get = store.get_incident

        def get_then_reapprove(incident_id):
            snapshot = real_get(incident_id)
            monkeypatch.setattr(store, "get_incident", real_get)
            store.record_investigation(incident_id, investigation(OTHER_TARGET))
            store.merge_incident(incident_id, {"approval": approval_of(OTHER_TARGET, approved_at="later")}, status="approved")
            return snapshot

        monkeypatch.setattr(store, "get_incident", get_then_reapprove)

        with pytest.raises(RemediationError, match="no longer approved"):
            executor.execute("inc-1", "op", revision)

        assert sent == []
        assert real_get("inc-1")["status"] == "approved"

    def test_a_failed_action_is_not_retried_after_another_proposal(self, store, executor, monkeypatch):
        approve_in(store, "inc-1")

        def investigate_then_fail(url, **_):
            store.record_investigation("inc-1", investigation(OTHER_TARGET))
            raise httpx.ConnectError("refused")

        monkeypatch.setattr(executor._client, "post", investigate_then_fail)

        with pytest.raises(RemediationError):
            run(executor)

        assert store.get_incident("inc-1")["status"] == "recommendation_pending"
        with pytest.raises(RemediationError, match="requires an approved"):
            run(executor)
