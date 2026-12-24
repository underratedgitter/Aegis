"""OIDC single sign-on for the control room, against a mock identity provider.

The IdP is a stub behind httpx.MockTransport: RSA keys are generated here and the JWKS is
served from them, so signature, claim and nonce checks run for real without a network.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from approvals import reviewed
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis.control_plane import app, store
from aegis.models import recommendation_revision
from aegis.oidc import (
    DISCOVERY_RETRY_SECONDS,
    MAX_PENDING_PER_ADDRESS,
    MAX_SESSIONS_PER_SUBJECT,
    TRANSACTION_TTL_SECONDS,
    OidcBusyError,
    OidcClient,
    OidcError,
    role_for_groups,
)
from aegis.rbac import Role
from aegis.settings import Settings, SettingsError

ROOT = Path(__file__).resolve().parent.parent
ISSUER = "https://idp.example.com/realms/aegis"
CLIENT_ID = "aegis-ui"
REDIRECT_URI = "https://aegis.example.com/auth/callback"
MAPPING = "aegis-admins=admin,sre=approver,oncall=responder"
ADMIN = {"Authorization": "Bearer admin-key"}
SESSION_COOKIE = "__Host-aegis_session"
RECOMMENDATION = {
    "action": "clear_fault",
    "target": "checkout",
    "parameters": {"fault": "latency"},
}
REVISION = recommendation_revision(reviewed(RECOMMENDATION))


class FakeIdp:
    """Discovery, JWKS and token endpoints for one issuer, signing with a key made here."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "key-1"
        self.id_token = ""
        self.token_requests: list[dict[str, str]] = []
        self.jwks_fetches = 0
        self.discovery_issuer = ISSUER
        self.token_endpoint = f"{ISSUER}/protocol/openid-connect/token"
        self.jwks_uri = f"{ISSUER}/protocol/openid-connect/certs"

    def jwks(self) -> dict:
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return {"keys": [{**jwk, "kid": self.kid, "use": "sig", "alg": "RS256"}]}

    def sign(self, key=None, algorithm: str = "RS256", **overrides) -> str:
        now = int(time.time())
        claims = {
            "iss": ISSUER,
            "sub": "user-1",
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "preferred_username": "alice@example.com",
            "groups": ["sre"],
        }
        claims.update(overrides)
        claims = {name: value for name, value in claims.items() if value is not None}
        return jwt.encode(claims, key or self.key, algorithm=algorithm, headers={"kid": self.kid})

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": self.discovery_issuer,
                    "authorization_endpoint": f"{ISSUER}/protocol/openid-connect/auth",
                    "token_endpoint": self.token_endpoint,
                    "jwks_uri": self.jwks_uri,
                    "id_token_signing_alg_values_supported": ["RS256"],
                },
            )
        if path.endswith("/certs"):
            self.jwks_fetches += 1
            return httpx.Response(200, json=self.jwks())
        if path.endswith("/token"):
            self.token_requests.append({k: v[0] for k, v in parse_qs(request.content.decode()).items()})
            return httpx.Response(200, json={"id_token": self.id_token, "token_type": "Bearer"})
        return httpx.Response(404)


def _settings(**overrides) -> Settings:
    values = {
        "api_key": "admin-key",
        "oidc_issuer": ISSUER,
        "oidc_client_id": CLIENT_ID,
        "oidc_client_secret": "client-secret",
        "oidc_redirect_uri": REDIRECT_URI,
        "oidc_role_mapping_raw": MAPPING,
    }
    return Settings(**{**values, **overrides})


@pytest.fixture
def idp() -> FakeIdp:
    return FakeIdp()


@pytest.fixture
def client(monkeypatch, idp):
    monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
    monkeypatch.setattr(
        control_plane,
        "oidc_client",
        OidcClient(_settings(), http=httpx.Client(transport=httpx.MockTransport(idp.handler))),
    )
    control_plane._auth_failures.reset()
    control_plane._login_failure_audits.reset()
    with store.lock:
        store.db.execute("DELETE FROM audit_log")
        store.db.commit()
    # Secure cookies are only kept over https, and the redirect to the IdP must not be followed.
    yield TestClient(app, base_url="https://testserver", follow_redirects=False)
    control_plane._auth_failures.reset()


def _hs256(secret: bytes, header: dict, claims: dict) -> str:
    def part(value: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    signing_input = f"{part(header)}.{part(claims)}"
    signature = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{base64.urlsafe_b64encode(signature).rstrip(b'=').decode()}"


def _begin(client) -> dict[str, str]:
    response = client.get("/auth/login")
    assert response.status_code == 302, response.text
    return {name: values[0] for name, values in parse_qs(urlsplit(response.headers["location"]).query).items()}


def _sign_in(client, idp, *, key=None, **overrides) -> httpx.Response:
    query = _begin(client)
    idp.id_token = idp.sign(key=key, **{"nonce": query["nonce"], **overrides})
    return client.get("/auth/callback", params={"code": "auth-code", "state": query["state"]})


def _tag(subject: str) -> str:
    return hashlib.sha256(subject.encode()).hexdigest()[:8]


def _csrf(client) -> dict[str, str]:
    return {"X-CSRF-Token": client.get("/api/me").json()["csrf_token"]}


def _pending(incident_id: str) -> None:
    store.upsert_incident(incident_id, "SSO test", "high", f"service:{incident_id}", {"n": 0})
    store.merge_incident(incident_id, {"recommendation": RECOMMENDATION}, status="recommendation_pending")


def _audit(client, action: str) -> list[dict]:
    return client.get("/api/audit", params={"action": action}, headers=ADMIN).json()["entries"]


class TestSettings:
    def test_a_blank_issuer_is_off_everywhere(self, tmp_path):
        # Settings validation already treats a whitespace issuer as unset; the control plane must too,
        # or it would serve a login that can only fail and tell every 401 to try it.
        env = {
            **os.environ,
            "AEGIS_OIDC_ISSUER": "   ",
            "AEGIS_API_KEY": "admin-key",
            "AEGIS_DB_PATH": str(tmp_path / "aegis.db"),
            "AEGIS_LOG_DIR": str(tmp_path / "logs"),
        }
        script = (
            "from fastapi.testclient import TestClient\n"
            "from aegis.control_plane import app, oidc_client\n"
            "c = TestClient(app, follow_redirects=False)\n"
            "r = c.get('/api/me')\n"
            "print(oidc_client, c.get('/auth/login').status_code, r.status_code, 'x-aegis-sso' in r.headers)\n"
        )

        out = subprocess.run(
            [sys.executable, "-c", script], cwd=ROOT, env=env, capture_output=True, text=True, check=True
        ).stdout

        assert out.splitlines()[-1] == "None 404 401 False"

    def test_sso_is_off_by_default(self, monkeypatch):
        monkeypatch.delenv("AEGIS_OIDC_ISSUER", raising=False)

        assert Settings().oidc_issuer == ""
        assert control_plane.oidc_client is None

    def test_the_role_mapping_is_parsed_into_roles(self):
        mapping = _settings().oidc_role_mapping

        assert mapping == {"aegis-admins": Role.ADMIN, "sre": Role.APPROVER, "oncall": Role.RESPONDER}

    @pytest.mark.parametrize(
        ("overrides", "message"),
        [
            ({"oidc_client_id": ""}, "AEGIS_OIDC_CLIENT_ID"),
            ({"oidc_redirect_uri": ""}, "AEGIS_OIDC_REDIRECT_URI"),
            ({"oidc_redirect_uri": "http://aegis.example.com/auth/callback"}, "AEGIS_OIDC_REDIRECT_URI"),
            ({"oidc_issuer": "http://idp.example.com"}, "AEGIS_OIDC_ISSUER"),
            ({"api_key": ""}, "AEGIS_API_KEY"),
            ({"oidc_role_mapping_raw": "sre=superuser"}, "AEGIS_OIDC_ROLE_MAPPING"),
            ({"oidc_role_mapping_raw": "sre"}, "AEGIS_OIDC_ROLE_MAPPING"),
            ({"oidc_session_ttl_seconds": 0}, "AEGIS_OIDC_SESSION_TTL_SECONDS"),
            ({"oidc_default_role_raw": "superuser"}, "AEGIS_OIDC_DEFAULT_ROLE"),
        ],
    )
    def test_a_half_configured_sso_refuses_to_start(self, overrides, message):
        with pytest.raises(SettingsError, match=message):
            _settings(**overrides)

    def test_a_default_role_is_off_unless_set(self):
        assert _settings().oidc_default_role is None
        assert _settings(oidc_default_role_raw="viewer").oidc_default_role is Role.VIEWER

    def test_loopback_http_is_allowed_for_local_development(self):
        settings = _settings(
            oidc_issuer="http://localhost:8080/realms/aegis",
            oidc_redirect_uri="http://localhost:8000/auth/callback",
        )

        assert settings.oidc_issuer.startswith("http://localhost")


GROUP_ROLES = {"aegis-admins": Role.ADMIN, "sre": Role.APPROVER, "oncall": Role.RESPONDER}


class TestRoleMapping:

    def test_the_most_privileged_mapped_group_wins(self):
        assert role_for_groups(["oncall", "sre"], GROUP_ROLES) is Role.APPROVER

    def test_unmapped_groups_and_a_missing_claim_get_no_role(self):
        assert role_for_groups(["finance"], GROUP_ROLES) is None
        assert role_for_groups(None, GROUP_ROLES) is None
        assert role_for_groups(42, GROUP_ROLES) is None

    def test_the_default_role_covers_only_users_in_no_mapped_group(self):
        assert role_for_groups(["finance"], GROUP_ROLES, Role.VIEWER) is Role.VIEWER
        assert role_for_groups(None, GROUP_ROLES, Role.VIEWER) is Role.VIEWER
        assert role_for_groups(["sre"], GROUP_ROLES, Role.VIEWER) is Role.APPROVER

    def test_a_single_string_claim_is_one_group(self):
        assert role_for_groups("sre", GROUP_ROLES) is Role.APPROVER

    def test_group_names_match_exactly(self):
        assert role_for_groups(["SRE", "sre-team"], GROUP_ROLES) is None


class TestLogin:
    def test_login_redirects_to_the_idp_with_pkce_state_and_nonce(self, client):
        response = client.get("/auth/login")
        query = {name: values[0] for name, values in parse_qs(urlsplit(response.headers["location"]).query).items()}

        assert response.headers["location"].startswith(f"{ISSUER}/protocol/openid-connect/auth?")
        assert query["response_type"] == "code"
        assert query["client_id"] == CLIENT_ID
        assert query["redirect_uri"] == REDIRECT_URI
        assert query["scope"] == "openid profile email"
        assert query["code_challenge_method"] == "S256"
        assert len(query["code_challenge"]) >= 43
        assert len(query["state"]) >= 32
        assert len(query["nonce"]) >= 32
        assert "response_mode" not in query

    def test_the_transaction_cookie_is_httponly_secure_and_lax(self, client):
        response = client.get("/auth/login")
        cookie = response.headers["set-cookie"].lower()

        assert "__host-aegis_oidc_tx=" in cookie
        assert "httponly" in cookie
        assert "secure" in cookie
        assert "samesite=lax" in cookie

    def test_every_cookie_carries_the_host_prefix_requirements(self, client, idp):
        responses = [
            client.get("/auth/login"),
            _sign_in(client, idp),
            client.post("/auth/logout", headers=_csrf(client)),
        ]

        cookies = [value for response in responses for value in response.headers.get_list("set-cookie")]

        assert len(cookies) == 4  # set and clear the transaction, set the session, clear it on logout
        for cookie in cookies:
            attributes = [part.strip().lower() for part in cookie.split(";")]
            assert cookie.startswith("__Host-"), cookie
            assert "secure" in attributes
            assert "path=/" in attributes
            assert not [a for a in attributes if a.startswith("domain")]

    def test_every_login_gets_fresh_state_nonce_and_challenge(self, client):
        first, second = _begin(client), _begin(client)

        assert {first[name] != second[name] for name in ("state", "nonce", "code_challenge")} == {True}

    def test_the_code_is_exchanged_with_the_matching_pkce_verifier(self, client, idp):
        query = _begin(client)
        idp.id_token = idp.sign(nonce=query["nonce"])
        client.get("/auth/callback", params={"code": "auth-code", "state": query["state"]})

        [request] = idp.token_requests
        digest = hashlib.sha256(request["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == query["code_challenge"]
        assert request["grant_type"] == "authorization_code"
        assert request["code"] == "auth-code"
        assert request["redirect_uri"] == REDIRECT_URI
        assert request["client_id"] == CLIENT_ID
        assert request["client_secret"] == "client-secret"


def _login(oidc, idp, address: str = "10.0.0.1", **claims):
    url, state = oidc.begin(address)
    idp.id_token = idp.sign(nonce=parse_qs(urlsplit(url).query)["nonce"][0], **claims)
    return oidc.complete("auth-code", state, state), state


class TestEndpointPinning:
    @staticmethod
    def _discover(idp, **settings):
        oidc = OidcClient(_settings(**settings), http=httpx.Client(transport=httpx.MockTransport(idp.handler)))
        return oidc.begin("10.0.0.1")

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("token_endpoint", "https://evil.example.net/token"),
            ("jwks_uri", "https://evil.example.net/certs"),
            ("token_endpoint", "https://idp.example.com.evil.net/token"),
            ("token_endpoint", "https://evilidp.example.com/token"),
            ("token_endpoint", "http://idp.example.com/token"),
            ("jwks_uri", "http://localhost:9/certs"),
        ],
    )
    def test_an_endpoint_off_the_issuers_host_or_without_https_is_refused(self, idp, field, value):
        setattr(idp, field, value)

        with pytest.raises(OidcError, match=field):
            self._discover(idp)

    def test_the_issuers_host_and_its_subdomains_are_accepted(self, idp):
        idp.token_endpoint = "https://IDP.example.com:8443/token"
        idp.jwks_uri = "https://keys.idp.example.com/certs"

        assert self._discover(idp)

    def test_cross_host_endpoints_need_the_explicit_opt_out(self, idp):
        idp.token_endpoint = "https://oauth2.googleapis.com/token"
        idp.jwks_uri = "https://www.googleapis.com/oauth2/v3/certs"

        assert self._discover(idp, oidc_allow_cross_host_endpoints=True)

    def test_the_opt_out_never_allows_plain_http_to_an_https_issuer(self, idp):
        idp.token_endpoint = "http://localhost:9/token"

        with pytest.raises(OidcError, match="token_endpoint"):
            self._discover(idp, oidc_allow_cross_host_endpoints=True)

    def test_a_local_http_issuer_may_use_its_own_http_endpoints(self, idp):
        idp.discovery_issuer = "http://localhost:8080/realms/aegis"
        idp.token_endpoint = "http://localhost:8080/realms/aegis/token"
        idp.jwks_uri = "http://localhost:8080/realms/aegis/certs"
        settings = _settings(oidc_issuer="http://localhost:8080/realms/aegis", oidc_redirect_uri="http://localhost:8000/auth/callback")
        oidc = OidcClient(settings, http=httpx.Client(transport=httpx.MockTransport(idp.handler)))

        assert oidc.begin("10.0.0.1")

    def test_the_opt_out_is_off_by_default_and_must_be_a_boolean(self):
        assert _settings().oidc_allow_cross_host_endpoints is False
        with pytest.raises(SettingsError, match="AEGIS_OIDC_ALLOW_CROSS_HOST_ENDPOINTS"):
            _settings(oidc_allow_cross_host_endpoints="maybe")


class TestIdpOutage:
    def test_a_failed_discovery_is_not_retried_for_a_short_while(self, idp):
        now = [1000.0]
        discovery_requests = []
        healthy = [False]

        def handler(request: httpx.Request) -> httpx.Response:
            discovery_requests.append(request.url)
            return idp.handler(request) if healthy[0] else httpx.Response(503)

        oidc = OidcClient(_settings(), http=httpx.Client(transport=httpx.MockTransport(handler)), clock=lambda: now[0])

        for _ in range(3):
            with pytest.raises(OidcError, match="discovery failed"):
                oidc.begin("10.0.0.1")
        assert len(discovery_requests) == 1

        now[0] += DISCOVERY_RETRY_SECONDS + 1
        healthy[0] = True
        assert oidc.begin("10.0.0.1")
        assert len(discovery_requests) == 2

    def test_a_hung_idp_does_not_starve_the_api(self, monkeypatch):
        hung = threading.Event()
        release = threading.Event()

        def handler(request: httpx.Request) -> httpx.Response:
            hung.set()
            release.wait(30)
            return httpx.Response(503)

        monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
        monkeypatch.setattr(
            control_plane, "oidc_client", OidcClient(_settings(), http=httpx.Client(transport=httpx.MockTransport(handler)))
        )
        control_plane._auth_failures.reset()

        async def api_answer_time() -> tuple[float, int]:
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="https://testserver") as http:
                # More sign-ins than the default threadpool has threads.
                logins = [asyncio.create_task(http.get("/auth/login")) for _ in range(60)]
                try:
                    while not hung.is_set():
                        await asyncio.sleep(0.01)
                    await asyncio.sleep(0.3)
                    started = time.perf_counter()
                    me = await asyncio.wait_for(http.get("/api/me", headers=ADMIN), timeout=3)
                    return time.perf_counter() - started, me.status_code
                finally:
                    release.set()
                    await asyncio.gather(*logins, return_exceptions=True)

        elapsed, status = asyncio.run(api_answer_time())

        assert status == 200
        assert elapsed < 1

    def test_a_sign_in_that_outlasts_its_deadline_is_a_502(self, client, idp, monkeypatch):
        release = threading.Event()
        monkeypatch.setattr(control_plane, "SSO_DEADLINE_SECONDS", 0.2)
        monkeypatch.setattr(
            control_plane,
            "oidc_client",
            OidcClient(_settings(), http=httpx.Client(transport=httpx.MockTransport(lambda r: release.wait(10) and httpx.Response(503)))),
        )
        try:
            started = time.perf_counter()
            response = client.get("/auth/login")
            elapsed = time.perf_counter() - started
        finally:
            release.set()

        assert response.status_code == 502
        assert elapsed < 2


class TestFloodLimits:
    @pytest.fixture
    def oidc(self, idp) -> OidcClient:
        return OidcClient(_settings(), http=httpx.Client(transport=httpx.MockTransport(idp.handler)))

    def test_one_address_cannot_evict_another_addresss_pending_login(self, oidc, idp):
        victim_url, victim_state = oidc.begin("10.0.0.1")
        first_attacker = oidc.begin("10.0.0.2")[1]
        for _ in range(MAX_PENDING_PER_ADDRESS):
            oidc.begin("10.0.0.2")

        with pytest.raises(OidcError, match="expired or already used"):
            oidc.complete("auth-code", first_attacker, first_attacker)
        idp.id_token = idp.sign(nonce=parse_qs(urlsplit(victim_url).query)["nonce"][0])
        assert oidc.complete("auth-code", victim_state, victim_state).subject == "user-1"

    def test_a_full_table_refuses_new_logins_instead_of_evicting(self, oidc, idp, monkeypatch):
        monkeypatch.setattr("aegis.oidc.MAX_PENDING_LOGINS", 2)
        waiting = [oidc.begin(f"10.0.0.{n}") for n in (1, 2)]

        with pytest.raises(OidcBusyError):
            oidc.begin("10.0.0.3")
        url, state = waiting[0]
        idp.id_token = idp.sign(nonce=parse_qs(urlsplit(url).query)["nonce"][0])
        assert oidc.complete("auth-code", state, state).subject == "user-1"

    def test_an_expired_pending_login_frees_room(self, idp, monkeypatch):
        monkeypatch.setattr("aegis.oidc.MAX_PENDING_LOGINS", 1)
        now = [0.0]
        oidc = OidcClient(
            _settings(), http=httpx.Client(transport=httpx.MockTransport(idp.handler)), clock=lambda: now[0]
        )
        oidc.begin("10.0.0.1")
        now[0] = TRANSACTION_TTL_SECONDS + 1

        assert oidc.begin("10.0.0.2")

    def test_the_login_route_answers_503_when_the_table_is_full(self, client, monkeypatch):
        monkeypatch.setattr("aegis.oidc.MAX_PENDING_LOGINS", 1)
        other = TestClient(app, base_url="https://testserver", client=("203.0.113.9", 5000), follow_redirects=False)
        assert other.get("/auth/login").status_code == 302

        assert client.get("/auth/login").status_code == 503

    def test_one_subject_cannot_evict_another_subjects_session(self, oidc, idp):
        bystander, _ = _login(oidc, idp, sub="user-2")
        sessions = [_login(oidc, idp, sub="user-1")[0] for _ in range(MAX_SESSIONS_PER_SUBJECT + 1)]

        assert oidc.session(sessions[0].id) is None
        assert all(oidc.session(s.id) is not None for s in sessions[1:])
        assert oidc.session(bystander.id) is not None


class TestCallback:
    def test_anonymous_failed_callbacks_cannot_flood_the_audit_log(self, client, caplog):
        limit = control_plane._login_failure_audits.max_failures

        for _ in range(limit * 3):
            assert client.get("/auth/callback", params={"error": "access_denied"}).status_code == 401

        assert len(_audit(client, "oidc_login_failed")) == limit
        assert caplog.text.count("oidc sign-in refused") == limit * 3

    def test_the_failure_audit_budget_is_per_address(self, client):
        limit = control_plane._login_failure_audits.max_failures
        for _ in range(limit + 2):
            client.get("/auth/callback", params={"error": "x"})

        other = TestClient(app, base_url="https://testserver", client=("203.0.113.9", 5000), follow_redirects=False)
        other.get("/auth/callback", params={"error": "x"})

        assert len(_audit(client, "oidc_login_failed")) == limit + 1

    def test_a_valid_sign_in_sets_an_httponly_secure_lax_session_cookie(self, client, idp):
        response = _sign_in(client, idp)

        assert response.status_code == 303
        assert response.headers["location"] == "/"
        cookies = [value.lower() for value in response.headers.get_list("set-cookie")]
        [session] = [value for value in cookies if value.startswith(f"{SESSION_COOKIE.lower()}=")]
        assert "httponly" in session
        assert "secure" in session
        assert "samesite=lax" in session
        assert "max-age=28800" in session

    def test_the_session_names_the_user_and_maps_the_group_to_a_role(self, client, idp):
        _sign_in(client, idp, groups=["sre"])

        me = client.get("/api/me").json()

        assert me["name"] == "oidc:alice@example.com"
        assert me["role"] == "approver"
        assert me["source"] == "oidc"
        assert "approve" in me["permissions"]
        assert "principals" not in me["permissions"]
        assert me["csrf_token"]

    @pytest.mark.parametrize("groups", [["finance"], None, []], ids=["unmapped", "no-claim", "empty"])
    def test_a_user_in_no_mapped_group_is_refused_a_session(self, client, idp, groups):
        response = _sign_in(client, idp, groups=groups)

        assert response.status_code == 403
        assert "text/html" in response.headers["content-type"]
        assert "set-cookie" not in response.headers or SESSION_COOKIE not in response.headers["set-cookie"]
        assert client.get("/api/me").status_code == 401
        assert not _audit(client, "oidc_login")
        [entry] = _audit(client, "oidc_login_failed")
        assert entry["sub"] == "user-1"
        assert "no mapped group" in entry["reason"]

    def test_the_refusal_page_reflects_nothing_from_the_token(self, client, idp):
        response = _sign_in(client, idp, groups=["x"], preferred_username="<script>alert(1)</script>")

        assert response.status_code == 403
        assert "script" not in response.text
        assert "user-1" not in response.text

    def test_an_explicit_default_role_lets_an_unmapped_user_in(self, client, idp, monkeypatch):
        http = httpx.Client(transport=httpx.MockTransport(idp.handler))
        settings = _settings(oidc_default_role_raw="viewer")
        monkeypatch.setattr(control_plane, "oidc_client", OidcClient(settings, http=http))

        assert _sign_in(client, idp, groups=["finance"]).status_code == 303

        me = client.get("/api/me").json()
        assert me["role"] == "viewer"
        assert me["permissions"] == ["read"]

    def test_the_session_is_not_valid_for_the_tx_cookie_alone(self, client):
        client.get("/auth/login")

        assert client.get("/api/me").status_code == 401

    def test_a_user_name_is_reduced_to_safe_characters(self, client, idp):
        _sign_in(client, idp, preferred_username="eve\nforged: admin")

        assert client.get("/api/me").json()["name"] == f"oidc:eve_forged_ admin~{_tag('user-1')}"

    def test_the_name_claim_is_configurable(self, client, idp, monkeypatch):
        settings = _settings(oidc_name_claim="email")
        http = httpx.Client(transport=httpx.MockTransport(idp.handler))
        monkeypatch.setattr(control_plane, "oidc_client", OidcClient(settings, http=http))

        _sign_in(client, idp, email="alice.smith@example.com")

        assert client.get("/api/me").json()["name"] == "oidc:alice.smith@example.com"

    def test_the_name_falls_back_to_the_subject_with_its_hash(self, client, idp):
        _sign_in(client, idp, preferred_username=None)

        assert client.get("/api/me").json()["name"] == f"oidc:user-1~{_tag('user-1')}"

    def test_a_cleaned_name_carries_a_hash_of_the_subject(self, client, idp):
        _sign_in(client, idp, preferred_username="a$b")

        assert client.get("/api/me").json()["name"] == f"oidc:a_b~{_tag('user-1')}"

    def test_a_cleaned_name_cannot_equal_another_accounts_name(self, client, idp):
        _sign_in(client, idp, sub="user-1", preferred_username="a$b")
        cleaned = client.get("/api/me").json()["name"]
        other = TestClient(app, base_url="https://testserver", follow_redirects=False)
        _sign_in(other, idp, sub="user-2", preferred_username="a_b")
        plain = other.get("/api/me").json()["name"]
        forger = TestClient(app, base_url="https://testserver", follow_redirects=False)
        _sign_in(forger, idp, sub="user-3", preferred_username=cleaned.removeprefix("oidc:"))
        forged = forger.get("/api/me").json()["name"]

        assert plain == "oidc:a_b"
        assert len({cleaned, plain, forged}) == 3

    def test_a_long_name_is_cut_to_fit_with_its_hash(self, client, idp):
        _sign_in(client, idp, preferred_username="x" * 200)

        name = client.get("/api/me").json()["name"]

        assert len(name) == 80
        assert name.endswith(f"~{_tag('user-1')}")

    def test_a_clean_name_is_left_alone(self, client, idp):
        _sign_in(client, idp, preferred_username="alice.smith@example.com")

        assert client.get("/api/me").json()["name"] == "oidc:alice.smith@example.com"

    def test_a_sign_in_is_audited_with_the_subject_and_never_the_tokens(self, client, idp):
        _sign_in(client, idp)

        [entry] = _audit(client, "oidc_login")

        assert entry["principal"] == "oidc:alice@example.com"
        assert entry["sub"] == "user-1"
        assert entry["role"] == "approver"
        assert idp.id_token not in str(entry)

    @pytest.mark.parametrize(
        "overrides",
        [
            {"aud": "someone-else"},
            {"aud": ["aegis-ui", "other-app"]},
            {"iss": "https://evil.example.com"},
            {"exp": int(time.time()) - 600},
            {"nonce": "not-the-nonce"},
            {"sub": None},
            {"exp": None},
            {"iat": None},
            {"nonce": None},
        ],
        ids=["wrong-aud", "aud-list-without-azp", "wrong-iss", "expired", "bad-nonce", "no-sub", "no-exp", "no-iat", "no-nonce"],
    )
    def test_a_bad_id_token_is_refused_and_creates_no_session(self, client, idp, overrides):
        response = _sign_in(client, idp, **overrides)

        assert response.status_code == 401
        assert SESSION_COOKIE not in response.headers.get("set-cookie", "")
        assert client.get("/api/me").status_code == 401
        [entry] = _audit(client, "oidc_login_failed")
        assert idp.id_token not in str(entry)

    def test_an_audience_list_is_accepted_when_azp_is_this_client(self, client, idp):
        response = _sign_in(client, idp, aud=["aegis-ui", "other-app"], azp="aegis-ui")

        assert response.status_code == 303

    def test_a_token_signed_by_another_key_is_refused(self, client, idp):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        response = _sign_in(client, idp, key=other)

        assert response.status_code == 401
        assert client.get("/api/me").status_code == 401

    def test_an_hs256_token_signed_with_the_public_key_is_refused(self, client, idp):
        # The classic confusion attack: sign with HMAC, using the published public key as the secret.
        secret = jwt.algorithms.RSAAlgorithm.to_jwk(idp.key.public_key()).encode()
        query = _begin(client)
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": "x", "aud": CLIENT_ID, "iat": now, "exp": now + 60, "nonce": query["nonce"]}
        idp.id_token = _hs256(secret, {"alg": "HS256", "typ": "JWT", "kid": idp.kid}, claims)

        response = client.get("/auth/callback", params={"code": "c", "state": query["state"]})

        assert response.status_code == 401

    def test_an_unsigned_token_is_refused(self, client, idp):
        query = _begin(client)
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": "x", "aud": CLIENT_ID, "iat": now, "exp": now + 60, "nonce": query["nonce"]}
        idp.id_token = jwt.encode(claims, None, algorithm="none")

        response = client.get("/auth/callback", params={"code": "c", "state": query["state"]})

        assert response.status_code == 401

    def test_a_state_that_does_not_match_the_browser_cookie_is_refused(self, client, idp):
        query = _begin(client)
        idp.id_token = idp.sign(nonce=query["nonce"])
        client.cookies.clear()
        other = _begin(client)

        response = client.get("/auth/callback", params={"code": "c", "state": query["state"]})

        assert response.status_code == 401
        assert other["state"] != query["state"]
        assert idp.token_requests == []

    def test_a_callback_without_the_browser_cookie_is_refused(self, client, idp):
        query = _begin(client)
        idp.id_token = idp.sign(nonce=query["nonce"])
        client.cookies.clear()

        response = client.get("/auth/callback", params={"code": "c", "state": query["state"]})

        assert response.status_code == 401
        assert idp.token_requests == []

    def test_a_state_can_only_be_used_once(self, client, idp):
        query = _begin(client)
        idp.id_token = idp.sign(nonce=query["nonce"])
        first = client.get("/auth/callback", params={"code": "c", "state": query["state"]})
        client.cookies.clear()
        client.cookies.set("aegis_oidc_tx", query["state"], domain="testserver")

        replay = client.get("/auth/callback", params={"code": "c", "state": query["state"]})

        assert first.status_code == 303
        assert replay.status_code == 401

    def test_an_error_from_the_idp_is_a_failed_sign_in(self, client):
        query = _begin(client)

        response = client.get(
            "/auth/callback", params={"error": "access_denied", "state": query["state"]}
        )

        assert response.status_code == 401
        assert client.get("/api/me").status_code == 401

    def test_a_discovery_document_for_another_issuer_is_refused(self, client, idp):
        idp.discovery_issuer = "https://evil.example.com"

        response = client.get("/auth/login")

        assert response.status_code == 502

    def test_the_jwks_is_cached_between_sign_ins(self, client, idp):
        _sign_in(client, idp)
        _sign_in(client, idp)

        assert idp.jwks_fetches == 1

    def test_a_rotated_signing_key_is_picked_up_without_a_restart(self, client, idp, monkeypatch):
        _sign_in(client, idp)
        idp.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        idp.kid = "key-2"
        monkeypatch.setattr("aegis.oidc.JWKS_REFRESH_MINIMUM_SECONDS", 0)

        response = _sign_in(client, idp)

        assert response.status_code == 303
        assert idp.jwks_fetches == 2


class TestSessionAuthentication:
    def test_a_reader_session_needs_no_csrf_token_for_gets(self, client, idp):
        _sign_in(client, idp)

        assert client.get("/api/incidents").status_code == 200

    def test_approving_with_a_session_records_a_verified_named_approver(self, client, idp):
        _sign_in(client, idp, groups=["sre"])
        _pending("inc-sso-approve")

        response = client.post(
            "/api/incidents/inc-sso-approve/approve",
            json={"approver": "someone-else", "recommendation_revision": REVISION},
            headers=_csrf(client),
        )

        assert response.status_code == 200, response.text
        approval = response.json()["data"]["approval"]
        assert approval["approver"] == "oidc:alice@example.com"
        assert approval["actor_verified"] is True
        [entry] = client.get(
            "/api/audit", params={"incident_id": "inc-sso-approve", "action": "approve"}, headers=ADMIN
        ).json()["entries"]
        assert entry["approver"] == "oidc:alice@example.com"
        assert entry["actor_verified"] is True
        assert entry["principal"] == "oidc:alice@example.com"
        assert entry["sub"] == "user-1"
        assert approval["sub"] == "user-1"

    def test_the_subject_is_recorded_on_a_resolution_and_a_batch_approval(self, client, idp):
        _sign_in(client, idp, groups=["sre"])
        _pending("inc-sso-sub-resolve")

        resolved = client.post(
            "/api/incidents/inc-sso-sub-resolve/resolve",
            json={"approver": "someone", "note": "done"},
            headers=_csrf(client),
        )
        _pending("inc-sso-sub-batch")
        batch = client.post(
            "/api/incidents/batch/approve",
            json={
                "approver": "someone",
                "incidents": [{"id": "inc-sso-sub-batch", "recommendation_revision": REVISION}],
            },
            headers=_csrf(client),
        )

        assert resolved.status_code == 200, resolved.text
        assert resolved.json()["data"]["resolution"]["sub"] == "user-1"
        assert batch.status_code == 200, batch.text
        approval = client.get("/api/incidents/inc-sso-sub-batch").json()["data"]["approval"]
        assert approval["sub"] == "user-1"
        [entry] = _audit(client, "batch_approve")
        assert entry["sub"] == "user-1"

    def test_the_role_limits_what_a_session_may_do(self, client, idp):
        _sign_in(client, idp, groups=["oncall"])
        _pending("inc-sso-responder")

        response = client.post(
            "/api/incidents/inc-sso-responder/approve",
            json={"approver": "alice", "recommendation_revision": REVISION},
            headers=_csrf(client),
        )

        assert response.status_code == 403

    def test_a_state_changing_request_without_the_csrf_token_is_refused(self, client, idp):
        _sign_in(client, idp, groups=["sre"])
        _pending("inc-sso-csrf")

        response = client.post("/api/incidents/inc-sso-csrf/approve", json={"approver": "alice", "recommendation_revision": REVISION})

        assert response.status_code == 403
        assert store.get_incident("inc-sso-csrf")["status"] == "recommendation_pending"

    def test_a_wrong_csrf_token_is_refused(self, client, idp):
        _sign_in(client, idp, groups=["sre"])
        _pending("inc-sso-csrf-wrong")

        response = client.post(
            "/api/incidents/inc-sso-csrf-wrong/approve",
            json={"approver": "alice", "recommendation_revision": REVISION},
            headers={"X-CSRF-Token": "guess"},
        )

        assert response.status_code == 403

    def test_the_csrf_token_of_another_session_is_refused(self, client, idp):
        _sign_in(client, idp, groups=["sre"])
        stolen = _csrf(client)
        client.cookies.clear()
        _sign_in(client, idp, sub="user-2", groups=["sre"])
        _pending("inc-sso-csrf-other")

        response = client.post(
            "/api/incidents/inc-sso-csrf-other/approve", json={"approver": "alice", "recommendation_revision": REVISION}, headers=stolen
        )

        assert response.status_code == 403

    def test_a_bearer_token_needs_no_csrf_token_and_keeps_working(self, client, idp):
        _pending("inc-sso-bearer")

        response = client.post(
            "/api/incidents/inc-sso-bearer/approve", json={"approver": "ada", "recommendation_revision": REVISION}, headers=ADMIN
        )

        assert response.status_code == 200
        assert response.json()["data"]["approval"]["actor_verified"] is False

    def test_a_bad_bearer_token_is_not_rescued_by_a_valid_session(self, client, idp):
        _sign_in(client, idp)

        response = client.get("/api/me", headers={"Authorization": "Bearer wrong"})

        assert response.status_code == 401

    def test_a_forged_session_cookie_is_a_plain_401_and_not_a_lockout_strike(self, client):
        client.cookies.set(SESSION_COOKIE, "forged", domain="testserver")

        statuses = [client.get("/api/me").status_code for _ in range(control_plane.settings.auth_fail_max + 2)]

        assert set(statuses) == {401}
        assert client.get("/api/me", headers=ADMIN).status_code == 200

    def test_an_expired_session_is_refused(self, client, idp, monkeypatch):
        _sign_in(client, idp)
        real = time.monotonic()
        monkeypatch.setattr(control_plane.oidc_client, "clock", lambda: real + 28801)

        assert client.get("/api/me").status_code == 401


class TestLogout:
    def test_logout_ends_the_session_and_clears_the_cookie(self, client, idp):
        _sign_in(client, idp)
        headers = _csrf(client)
        session_id = client.cookies.get(SESSION_COOKIE)

        response = client.post("/auth/logout", headers=headers)

        assert response.status_code == 200
        assert f"{SESSION_COOKIE}=" in response.headers["set-cookie"]
        assert "max-age=0" in response.headers["set-cookie"].lower()
        assert client.get("/api/me").status_code == 401
        client.cookies.set(SESSION_COOKIE, session_id, domain="testserver")
        assert client.get("/api/me").status_code == 401
        [entry] = _audit(client, "oidc_logout")
        assert entry["principal"] == "oidc:alice@example.com"

    def test_logout_needs_the_csrf_token(self, client, idp):
        _sign_in(client, idp)

        response = client.post("/auth/logout")

        assert response.status_code == 403
        assert client.get("/api/me").status_code == 200

    def test_logout_without_a_session_is_a_401(self, client):
        assert client.post("/auth/logout").status_code == 401


class TestAccessLog:
    def test_a_real_uvicorn_never_logs_the_callback_query(self, tmp_path):
        import logging

        import uvicorn

        lines: list[str] = []

        class Capture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                lines.append(record.getMessage())

        config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="off")
        server = uvicorn.Server(config)
        access = logging.getLogger("uvicorn.access")
        capture = Capture()
        access.addHandler(capture)
        access.setLevel(logging.INFO)
        thread = threading.Thread(target=server.run)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.02)
            assert server.started
            port = server.servers[0].sockets[0].getsockname()[1]
            httpx.get(f"http://127.0.0.1:{port}/auth/callback?code=AUTHCODE&state=STATEVALUE", follow_redirects=False)
        finally:
            server.should_exit = True
            thread.join(10)
            access.removeHandler(capture)

        [line] = [line for line in lines if "/auth/callback" in line]
        assert "AUTHCODE" not in line
        assert "STATEVALUE" not in line


class TestControlRoom:
    def test_the_control_room_echoes_the_csrf_token_and_can_sign_out(self):
        script = (control_plane.static_dir / "app.js").read_text()
        page = (control_plane.static_dir / "index.html").read_text()

        assert 'headers["X-CSRF-Token"] = state.session.csrf_token' in script
        assert '"/auth/logout"' in script
        assert '<p id="sso-login" class="muted" hidden><a href="/auth/login">' in page
        assert 'data-action="sign-out"' in page
        assert 'if (response.headers.get("X-Aegis-SSO")) $("sso-login").hidden = false;' in script


class TestSignInHint:
    def test_a_401_points_at_the_sign_in_only_while_sso_is_configured(self, client):
        response = client.get("/api/me")

        assert response.status_code == 401
        assert response.headers["X-Aegis-SSO"] == "/auth/login"


class TestOffByDefault:
    """With no AEGIS_OIDC_* settings nothing about the API changes."""

    @pytest.fixture
    def plain(self, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
        monkeypatch.setattr(control_plane, "oidc_client", None)
        control_plane._auth_failures.reset()
        yield TestClient(app, base_url="https://testserver", follow_redirects=False)
        control_plane._auth_failures.reset()

    @pytest.mark.parametrize(
        ("method", "path"),
        [("get", "/auth/login"), ("get", "/auth/callback"), ("post", "/auth/logout")],
    )
    def test_the_auth_routes_answer_not_found(self, plain, method, path):
        response = getattr(plain, method)(path)

        assert response.status_code == 404
        assert response.json() == {"detail": "Not Found"}

    def test_a_401_is_exactly_what_it_was(self, plain):
        response = plain.get("/api/me")

        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid or missing API key."}
        assert "x-aegis-sso" not in response.headers

    def test_a_session_cookie_is_ignored(self, plain):
        plain.cookies.set(SESSION_COOKIE, "forged", domain="testserver")

        assert plain.get("/api/me").status_code == 401

    def test_api_me_for_the_shared_key_is_unchanged(self, plain):
        body = plain.get("/api/me", headers=ADMIN).json()

        assert set(body) == {"name", "role", "source", "permissions"}
        assert body["source"] == "shared_key"

    def test_the_auth_routes_stay_out_of_the_openapi_schema(self, plain):
        paths = plain.get("/openapi.json").json()["paths"]

        assert not [path for path in paths if path.startswith("/auth")]


def test_auditor_group_stays_read_only_even_with_other_groups(client, idp, monkeypatch):
    settings = _settings(oidc_role_mapping_raw=MAPPING + ",reviewers=auditor")
    monkeypatch.setattr(
        control_plane, "oidc_client",
        OidcClient(settings, http=httpx.Client(transport=httpx.MockTransport(idp.handler))),
    )
    _sign_in(client, idp, groups=["aegis-admins", "reviewers"])
    assert client.get("/api/me").json()["role"] == "auditor"
    assert client.get("/api/audit/export").status_code == 200
    assert client.post("/api/engine/run-once", headers=_csrf(client)).status_code == 403
