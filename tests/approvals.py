"""What a person's review leaves behind, for tests that start from an approved fix."""

from aegis.models import approved_revision, recommendation_revision
from aegis.remediation import reviewable_recommendation

APPROVED_AT = "2026-01-01T00:00:00+00:00"


def reviewed(recommendation, settings=None):
    """The recommendation as the review shows it: values filled in, and its destination when it can run."""
    if settings is None:
        from aegis import control_plane

        settings = control_plane.remediation.settings
    return reviewable_recommendation(recommendation, settings)


def approval_of(recommendation, settings=None, approver="op", approved_at=APPROVED_AT):
    """The approval the control plane stores when a person approves this recommendation."""
    snapshot = reviewed(recommendation, settings)
    return {
        "approver": approver,
        "approved_at": approved_at,
        "recommendation": snapshot,
        "recommendation_revision": recommendation_revision(snapshot),
    }


def revision_of(store, incident_id):
    """The revision a person executing this incident was shown."""
    incident = store.get_incident(incident_id) or {"data": {}}
    return approved_revision(incident["data"].get("approval")) or "not-approved"


def run(executor, incident_id="inc-1", approver="op"):
    """Execute what the incident's approval covers, as the dashboard does."""
    return executor.execute(incident_id, approver, revision_of(executor.store, incident_id))


def approve_for_claim(store, incident_id="inc-1", approved_at=APPROVED_AT):
    """Approve the incident, opening it first when needed; the approval a claim has to name."""
    if store.get_incident(incident_id) is None:
        store.upsert_incident(incident_id, "t", "high", f"service:{incident_id}", {"n": 0})
    snapshot = {
        "action": "clear_fault",
        "target": "inventory",
        "parameters": {"fault": "dependency"},
        "destination": {"url": "http://inventory/admin/faults/clear"},
    }
    approval = {
        "approver": "op",
        "approved_at": approved_at,
        "recommendation": snapshot,
        "recommendation_revision": recommendation_revision(snapshot),
    }
    store.merge_incident(incident_id, {"recommendation": snapshot, "approval": approval}, status="approved")
    return approval


def reserve(
    store, key="k1", incident_id="inc-1", action="clear_fault", target="inventory", parameters=None, approver="op",
    *, owner="run-1", approval=None, max_per_window=5, window_seconds=300,
):
    """Claim an execution under `approval`, or under a fresh one."""
    return store.claim_execution(
        key, incident_id, action, target, parameters or {}, approver,
        owner=owner,
        approval=approval or approve_for_claim(store, incident_id),
        max_per_window=max_per_window,
        window_seconds=window_seconds,
    )


def finish(store, key, state, attempts, detail, *, owner="run-1", incident_id="inc-1"):
    """Record how a reserved execution ended."""
    approval = store.get_incident(incident_id)["data"]["approval"]
    return store.finish_execution(key, owner, state, attempts, detail, approval=approval)
