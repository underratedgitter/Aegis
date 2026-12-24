"""Named principals, their roles, and the permissions enforced on the API."""

import pytest
from approvals import reviewed
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.control_plane import app, store
from aegis.models import recommendation_revision
from aegis.rbac import ROLE_PERMISSIONS, Permission, Role

RECOMMENDATION = {
    "action": "clear_fault",
    "target": "checkout",
    "parameters": {"fault": "latency"},
}
REVISION = recommendation_revision(reviewed(RECOMMENDATION))
ADMIN = {"Authorization": "Bearer admin-key"}


def _clear_principals() -> None:
    with store.lock:
        store.db.execute("DELETE FROM principals")
        store.db.commit()


@pytest.fixture(autouse=True)
def _rbac_auth(monkeypatch):
    """Configure the shared admin key and start every test with no principals."""
    monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
    control_plane._auth_failures.reset()
    _clear_principals()
    yield
    control_plane._auth_failures.reset()
    _clear_principals()


@pytest.fixture
def client():
    return TestClient(app)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create(client, name: str, role: str) -> tuple[str, dict]:
    response = client.post(
        "/api/principals", json={"name": name, "role": role}, headers=ADMIN
    )
    assert response.status_code == 200, response.text
    body = response.json()
    return body["token"], body["principal"]


def _pending(incident_id: str) -> None:
    store.upsert_incident(
        incident_id, "RBAC test", "high", f"service:{incident_id}", {"n": 0}
    )
    store.merge_incident(
        incident_id,
        {"recommendation": RECOMMENDATION},
        status="recommendation_pending",
    )


def test_role_permissions_are_deny_by_default():
    assert ROLE_PERMISSIONS[Role.VIEWER] == {Permission.READ}
    assert Permission.APPROVE not in ROLE_PERMISSIONS[Role.RESPONDER]
    assert Permission.EXECUTE not in ROLE_PERMISSIONS[Role.RESPONDER]
    assert Permission.CHAOS not in ROLE_PERMISSIONS[Role.APPROVER]
    assert Permission.PRINCIPALS not in ROLE_PERMISSIONS[Role.APPROVER]
    assert ROLE_PERMISSIONS[Role.ADMIN] == frozenset(Permission)


def test_viewer_can_read_but_not_change_state(client):
    token, _ = _create(client, "viewer-one", "viewer")
    headers = _auth(token)

    assert client.get("/api/incidents", headers=headers).status_code == 200
    assert client.get("/api/overview", headers=headers).status_code == 200
    assert client.post("/api/engine/run-once", headers=headers).status_code == 403
    assert client.get("/api/audit", headers=headers).status_code == 403


def test_responder_can_resolve_but_not_approve(client):
    token, principal = _create(client, "responder-one", "responder")
    headers = _auth(token)
    store.upsert_incident("inc-rbac-resp", "RBAC", "high", "service:rbac-resp", {"n": 0})

    response = client.post(
        "/api/incidents/inc-rbac-resp/resolve",
        json={"approver": "someone-else", "note": "fixed by hand"},
        headers=headers,
    )

    assert response.status_code == 200
    resolution = store.get_incident("inc-rbac-resp")["data"]["resolution"]
    assert resolution["approver"] == principal["name"]
    assert (
        client.post(
            "/api/incidents/inc-rbac-resp/approve", json={}, headers=headers
        ).status_code
        == 403
    )


def test_approver_token_is_recorded_as_the_approver(client):
    token, principal = _create(client, "approver-one", "approver")
    _pending("inc-rbac-approve")

    response = client.post(
        "/api/incidents/inc-rbac-approve/approve",
        json={"approver": "someone-else", "recommendation_revision": REVISION},
        headers=_auth(token),
    )

    assert response.status_code == 200
    assert (
        response.json()["data"]["approval"]["approver"] == principal["name"]
    )
    audit = client.get(
        "/api/audit",
        params={"incident_id": "inc-rbac-approve"},
        headers=_auth(token),
    )
    assert audit.status_code == 200
    [entry] = audit.json()["entries"]
    assert entry["principal"] == principal["name"]


def test_shared_key_keeps_the_typed_approver(client):
    _pending("inc-rbac-shared")

    response = client.post(
        "/api/incidents/inc-rbac-shared/approve",
        json={"approver": "tester", "recommendation_revision": REVISION},
        headers=ADMIN,
    )

    assert response.status_code == 200
    assert response.json()["data"]["approval"]["approver"] == "tester"


def test_admin_can_create_rotate_disable_and_enable(client):
    admin_token, _ = _create(client, "root-admin", "admin")
    token, principal = _create(client, "temp-viewer", "viewer")
    assert client.get("/api/incidents", headers=_auth(token)).status_code == 200

    rotated = client.post(
        f"/api/principals/{principal['id']}/rotate", headers=_auth(admin_token)
    )
    assert rotated.status_code == 200
    new_token = rotated.json()["token"]
    assert new_token != token
    assert client.get("/api/incidents", headers=_auth(token)).status_code == 401
    assert client.get("/api/incidents", headers=_auth(new_token)).status_code == 200

    assert (
        client.post(
            f"/api/principals/{principal['id']}/disable", headers=_auth(admin_token)
        ).status_code
        == 200
    )
    assert client.get("/api/incidents", headers=_auth(new_token)).status_code == 401

    assert (
        client.post(
            f"/api/principals/{principal['id']}/enable", headers=_auth(admin_token)
        ).status_code
        == 200
    )
    assert client.get("/api/incidents", headers=_auth(new_token)).status_code == 200

    listing = client.get("/api/principals", headers=_auth(admin_token)).json()
    assert {item["name"] for item in listing["principals"]} == {
        "root-admin",
        "temp-viewer",
    }
    assert all("token_hash" not in item and "token" not in item for item in listing["principals"])


def test_principal_management_is_recorded_in_the_audit_log(client):
    """Minting, rotating, disabling and enabling a token all leave an audit trail."""
    _, principal = _create(client, "audited-viewer", "viewer")

    for action in ("rotate", "disable", "enable"):
        response = client.post(f"/api/principals/{principal['id']}/{action}", headers=ADMIN)
        assert response.status_code == 200, response.text

    for action in ("create", "rotate", "disable", "enable"):
        entries = client.get(
            "/api/audit", params={"action": f"principal_{action}"}, headers=ADMIN
        ).json()["entries"]
        [entry] = [item for item in entries if item.get("name") == "audited-viewer"]
        # The entry names the affected principal and the caller who acted on it.
        assert entry["role"] == "viewer"
        assert entry["principal"] == "operator"


def test_only_the_token_hash_is_stored(client):
    token, principal = _create(client, "hash-check", "viewer")

    with store.lock:
        row = store.db.execute(
            "SELECT token_hash FROM principals WHERE id = ?", (principal["id"],)
        ).fetchone()

    assert row is not None
    assert token not in row["token_hash"]
    assert len(row["token_hash"]) == 64


def test_duplicate_names_and_unknown_roles_are_rejected(client):
    _create(client, "duplicate-name", "viewer")

    duplicate = client.post(
        "/api/principals",
        json={"name": "duplicate-name", "role": "viewer"},
        headers=ADMIN,
    )
    unknown_role = client.post(
        "/api/principals", json={"name": "new-name", "role": "root"}, headers=ADMIN
    )
    short_name = client.post(
        "/api/principals", json={"name": "x", "role": "viewer"}, headers=ADMIN
    )

    assert duplicate.status_code == 409
    assert unknown_role.status_code == 422
    assert short_name.status_code == 422


def test_me_reports_the_callers_role_and_permissions(client):
    token, _ = _create(client, "self-viewer", "viewer")

    viewer = client.get("/api/me", headers=_auth(token))
    admin = client.get("/api/me", headers=ADMIN)

    assert viewer.status_code == 200
    assert viewer.json() == {
        "name": "self-viewer",
        "role": "viewer",
        "source": "token",
        "permissions": [Permission.READ.value],
    }
    assert admin.json()["role"] == "admin"
    assert admin.json()["source"] == "shared_key"
    assert set(admin.json()["permissions"]) == {permission.value for permission in Permission}


def test_me_omits_the_actions_a_responder_cannot_take(client):
    token, _ = _create(client, "self-responder", "responder")

    permissions = client.get("/api/me", headers=_auth(token)).json()["permissions"]

    assert "investigate" in permissions and "resolve" in permissions
    assert "approve" not in permissions
    assert "execute" not in permissions


def test_me_needs_a_token_when_a_key_is_configured(client):
    assert client.get("/api/me").status_code == 401


def test_me_grants_every_permission_in_demo_mode(client, monkeypatch):
    monkeypatch.setattr(control_plane, "API_KEY", "")

    body = client.get("/api/me").json()

    assert body["source"] == "open"
    assert body["role"] is None
    assert set(body["permissions"]) == {permission.value for permission in Permission}


def test_managing_principals_requires_the_shared_key(client, monkeypatch):
    monkeypatch.setattr(control_plane, "API_KEY", "")

    assert client.get("/api/principals").status_code == 503
    assert (
        client.post(
            "/api/principals", json={"name": "no-key", "role": "viewer"}
        ).status_code
        == 503
    )


def _audit_entries(client, incident_id: str, action: str) -> list[dict]:
    response = client.get(
        "/api/audit", params={"incident_id": incident_id, "action": action}, headers=ADMIN
    )
    assert response.status_code == 200, response.text
    return response.json()["entries"]


def test_shared_key_approval_is_marked_unverified(client):
    """The shared key cannot prove who typed the approver name, so the record says so."""
    _pending("inc-rbac-unverified")

    response = client.post(
        "/api/incidents/inc-rbac-unverified/approve",
        json={"approver": "ada", "recommendation_revision": REVISION},
        headers=ADMIN,
    )

    assert response.status_code == 200
    approval = response.json()["data"]["approval"]
    assert approval["approver"] == "ada"
    assert approval["actor_verified"] is False
    [event] = [e for e in response.json()["events"] if e["kind"] == "approval"]
    assert event["data"]["actor_verified"] is False
    [entry] = _audit_entries(client, "inc-rbac-unverified", "approve")
    assert entry["approver"] == "ada"
    assert entry["actor_verified"] is False
    assert entry["principal"] == "operator"


def test_token_approval_is_marked_verified(client):
    token, principal = _create(client, "approver-verified", "approver")
    _pending("inc-rbac-verified")

    response = client.post(
        "/api/incidents/inc-rbac-verified/approve",
        json={"approver": "someone-else", "recommendation_revision": REVISION},
        headers=_auth(token),
    )

    assert response.status_code == 200
    approval = response.json()["data"]["approval"]
    assert approval["approver"] == principal["name"]
    assert approval["actor_verified"] is True
    [entry] = _audit_entries(client, "inc-rbac-verified", "approve")
    assert entry["actor_verified"] is True


def test_shared_key_resolution_and_execution_are_marked_unverified(client):
    store.upsert_incident("inc-rbac-res", "RBAC", "high", "service:rbac-res", {"n": 0})

    response = client.post(
        "/api/incidents/inc-rbac-res/resolve",
        json={"approver": "ada", "note": "fixed by hand"},
        headers=ADMIN,
    )
    refused = client.post(
        "/api/incidents/inc-rbac-res/execute", json={"approver": "ada", "recommendation_revision": REVISION}, headers=ADMIN
    )

    assert response.status_code == 200
    assert store.get_incident("inc-rbac-res")["data"]["resolution"]["actor_verified"] is False
    [entry] = _audit_entries(client, "inc-rbac-res", "incident_resolve")
    assert entry["actor_verified"] is False
    assert refused.status_code == 409
    [execute] = _audit_entries(client, "inc-rbac-res", "execute_refused")
    assert execute["approver"] == "ada"
    assert execute["actor_verified"] is False


def test_an_admin_erases_a_principals_audit_identity_and_the_erasure_is_audited(client):
    token, principal = _create(client, "ada", "approver")
    _pending("inc-erase-1")
    approved = client.post(
        "/api/incidents/inc-erase-1/approve",
        json={"approver": "ada", "recommendation_revision": REVISION},
        headers=_auth(token),
    )
    assert approved.status_code == 200, approved.text
    with store.lock:
        store.db.execute("UPDATE audit_log SET client_ip = '203.0.113.9'")
        store.db.commit()

    response = client.post(f"/api/principals/{principal['id']}/audit-identity/erase", headers=ADMIN)

    assert response.status_code == 200
    assert response.json()["erased"] >= 1
    entries = client.get("/api/audit", params={"limit": 200}, headers=ADMIN).json()["entries"]
    approvals = [e for e in entries if e["action"] == "approve" and e.get("principal") == "ada"]
    assert approvals and all("client_ip" not in e for e in approvals)
    erasure = next(e for e in entries if e["action"] == "principal_audit_identity_erase")
    assert erasure["name"] == "ada"
    assert "203.0.113.9" not in str(erasure)  # the audit of the erasure does not re-record it


def test_erasing_audit_identity_is_admin_only_and_needs_a_known_principal(client):
    approver_token, approver = _create(client, "approver-one", "approver")
    url = f"/api/principals/{approver['id']}/audit-identity/erase"

    assert client.post(url, headers=_auth(approver_token)).status_code == 403
    assert client.post(url).status_code == 401
    assert client.post("/api/principals/99999/audit-identity/erase", headers=ADMIN).status_code == 404


def test_auditor_access_on_every_route(client):
    token, _ = _create(client, "compliance", "auditor")
    headers = _auth(token)
    _pending("audit-route")
    allowed = {
        "/api/me", "/api/incidents", "/api/incidents/export",
        "/api/incidents/{incident_id}", "/api/incidents/{incident_id}/postmortem",
        "/api/audit", "/api/audit/export",
    }
    # These are public, session lifecycle, or independently authenticated endpoints.
    separate = {
        "/", "/healthz", "/readyz", "/metrics", "/openapi.json", "/docs",
        "/docs/oauth2-redirect", "/redoc", "/auth/login", "/auth/callback", "/auth/logout",
    }
    seen = set()
    for route in app.routes:
        if route.path in separate or route.path == "/static":
            continue
        for method in route.methods:
            url = route.path.format(incident_id="audit-route", destination="slack", principal_id=1)
            response = client.request(method, url, headers=headers)
            if method == "GET" and route.path in allowed:
                seen.add(route.path)
                expected = 409 if url.endswith("/postmortem") else 200
            else:
                expected = 403
            assert response.status_code == expected, (method, url, response.text[:120])
    assert seen == allowed
    assert set(client.get("/api/me", headers=headers).json()["permissions"]) == {"incidents:read", "audit:read"}
    event = client.get("/api/audit?action=audit_export", headers=headers).json()["entries"][0]
    assert event["principal"] == "compliance" and event["request_id"]


@pytest.mark.parametrize("role", ["viewer", "responder"])
def test_audit_export_needs_audit_read(client, role):
    token, _ = _create(client, "restricted", role)
    assert client.get("/api/audit/export", headers=_auth(token)).status_code == 403
