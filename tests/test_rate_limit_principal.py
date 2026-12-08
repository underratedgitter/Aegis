"""Rate limits follow the authenticated principal, so tabs and shared addresses do not trip them."""

import pytest
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.auth import AuthFailureLimiter
from aegis.control_plane import app, store
from aegis.rbac import hash_token
from aegis.settings import Settings

SHARED_KEY = "shared-admin-key"
OFFICE = ("203.0.113.7", 40000)  # one NAT address in front of several people


def _client(peer: tuple[str, int] = OFFICE) -> TestClient:
    return TestClient(app, client=peer)


def _get(client: TestClient, token: str):
    return client.get("/api/runbooks", headers={"Authorization": f"Bearer {token}"})


@pytest.fixture(autouse=True)
def _limits(monkeypatch):
    monkeypatch.setattr(control_plane, "API_KEY", SHARED_KEY)
    monkeypatch.setattr(control_plane, "RATE_LIMIT_MAX_REQUESTS", 3)
    monkeypatch.setattr(control_plane, "RATE_LIMIT_MUTATION_MAX_REQUESTS", 2)
    monkeypatch.setattr(control_plane, "_auth_failures", AuthFailureLimiter(5, 60))
    with store.lock:
        store.db.execute("DELETE FROM principals")
        store.db.commit()
    yield
    with store.lock:
        store.db.execute("DELETE FROM principals")
        store.db.commit()


@pytest.fixture
def tokens():
    """Two viewers and a responder, each with a token."""
    made = {}
    for name, role in (("ann", "viewer"), ("bob", "viewer"), ("cy", "responder")):
        token = f"{name}-token-for-the-rate-limit-tests"
        store.create_principal(name, role, hash_token(token))
        made[name] = token
    return made


def test_people_behind_one_address_each_get_their_own_read_budget(tokens):
    client = _client()

    assert [_get(client, tokens["ann"]).status_code for _ in range(4)] == [200, 200, 200, 429]
    assert [_get(client, tokens["bob"]).status_code for _ in range(3)] == [200, 200, 200]


def test_one_principal_keeps_one_budget_across_tabs_and_addresses(tokens):
    home, phone = _client(("198.51.100.1", 1000)), _client(("198.51.100.2", 1000))

    assert [_get(home, tokens["ann"]).status_code for _ in range(3)] == [200, 200, 200]
    assert _get(phone, tokens["ann"]).status_code == 429


def test_the_mutation_budget_is_per_principal_too(tokens):
    client = _client()

    def resolve(token):
        return client.post(
            "/api/incidents/none/resolve",
            json={"note": "x", "approver": "me"},
            headers={"Authorization": f"Bearer {token}"},
        ).status_code

    assert [resolve(tokens["cy"]) for _ in range(3)][-1] == 429
    assert resolve(tokens["ann"]) != 429  # a viewer's own budget is untouched (it gets 403)


def test_the_shared_key_is_still_limited_per_address():
    one, other = _client(("198.51.100.1", 1000)), _client(("198.51.100.2", 1000))

    assert [_get(one, SHARED_KEY).status_code for _ in range(4)] == [200, 200, 200, 429]
    assert _get(other, SHARED_KEY).status_code == 200


def test_guessed_tokens_spend_the_address_budget_not_a_fresh_one_each(tokens):
    client = _client()

    codes = [_get(client, f"guess-{i}").status_code for i in range(4)]

    assert codes == [401, 401, 401, 429]
    # A guesser sharing the office address does not use up Ann's budget.
    assert _get(client, tokens["ann"]).status_code == 200


def test_failed_key_lockout_stays_per_address_and_beats_a_valid_token(tokens, monkeypatch):
    monkeypatch.setattr(control_plane, "RATE_LIMIT_MAX_REQUESTS", 100)
    monkeypatch.setattr(control_plane, "_auth_failures", AuthFailureLimiter(2, 60))
    office, elsewhere = _client(), _client(("198.51.100.9", 1000))

    assert [_get(office, f"guess-{i}").status_code for i in range(2)] == [401, 401]

    locked = _get(office, tokens["ann"])
    assert locked.status_code == 429
    assert "Retry-After" in locked.headers
    assert _get(elsewhere, tokens["ann"]).status_code == 200


def test_a_disabled_principal_falls_back_to_the_address_and_is_refused(tokens):
    principal = next(p for p in store.list_principals() if p["name"] == "ann")
    store.set_principal_disabled(principal["id"], True)

    assert _get(_client(), tokens["ann"]).status_code == 401


def test_the_default_read_budget_fits_several_dashboard_tabs():
    settings = Settings()
    tab_requests_per_minute = 60

    per_window = settings.rate_limit_window / 60 * tab_requests_per_minute
    assert settings.rate_limit_max >= 5 * per_window
