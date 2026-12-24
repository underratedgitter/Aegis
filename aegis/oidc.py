"""OIDC single sign-on: authorization code flow with PKCE, ID token validation, sessions.

Opt-in through AEGIS_OIDC_*. The IdP is discovered from its issuer, the ID token is checked
(signature, issuer, audience, expiry, nonce) before anything is trusted, and a verified user
becomes a session whose principal carries the role their IdP groups map to. Sessions live in
memory: the control plane is a single process, and a restart signs everyone out.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from aegis.rbac import Principal, Role
from aegis.settings import Settings, oidc_url_problem

if TYPE_CHECKING:
    from collections.abc import Callable

# The __Host- prefix makes a browser refuse these cookies unless they are Secure, set from this
# host with Path=/ and no Domain, so a sibling subdomain cannot plant or overwrite them.
SESSION_COOKIE = "__Host-aegis_session"
TRANSACTION_COOKIE = "__Host-aegis_oidc_tx"
# The browser must send this header, copied from /api/me, on every state-changing request
# made with a session cookie; a bearer token is not ambient, so it needs none.
CSRF_HEADER = "X-CSRF-Token"
NAME_PREFIX = "oidc:"
# Sent on 401 responses, and only while single sign-on is configured, so the control room
# knows to offer the sign-in link.
LOGIN_HINT_HEADER = "X-Aegis-SSO"

# Asymmetric algorithms only: a symmetric one would let anyone holding the public key forge tokens.
ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512"})
REQUIRED_CLAIMS = ("exp", "iat", "iss", "aud", "sub")
CLOCK_SKEW_SECONDS = 60
HTTP_TIMEOUT_SECONDS = 5
DISCOVERY_TTL_SECONDS = 3600
# After a failed discovery the IdP is left alone this long, so an outage is not hammered.
DISCOVERY_RETRY_SECONDS = 30
JWKS_TTL_SECONDS = 3600
# A token naming an unknown key id refetches the JWKS (a key rotation), at most this often,
# so a stream of forged key ids cannot turn into a stream of requests to the IdP.
JWKS_REFRESH_MINIMUM_SECONDS = 60
TRANSACTION_TTL_SECONDS = 600
MAX_PENDING_LOGINS = 1024
# A client address that starts more logins than this loses its own oldest, never anyone else's.
MAX_PENDING_PER_ADDRESS = 8
MAX_SESSIONS = 4096
# Signing in again (another browser, another tab) ends a person's oldest session past this many.
MAX_SESSIONS_PER_SUBJECT = 5
_UNSAFE_NAME_CHARACTERS = re.compile(r"[^A-Za-z0-9 ._@+-]")
MAX_NAME_CHARS = 80 - len(NAME_PREFIX)
NAME_TAG_CHARS = 8


class OidcError(Exception):
    """A sign-in or IdP failure. The message is safe to log and audit: it never holds a token."""


class OidcBusyError(OidcError):
    """Too many sign-ins are waiting on the IdP; try again shortly."""


class OidcAccessDeniedError(OidcError):
    """The IdP vouched for the user, but nothing grants them a role here, so no session is opened."""

    def __init__(self, subject: str) -> None:
        super().__init__("no mapped group matches this user")
        self.subject = subject


@dataclass(frozen=True)
class OidcSession:
    """A signed-in browser: who they are, what they may do, and the token that guards its writes."""

    id: str
    csrf_token: str
    principal: Principal
    subject: str
    expires_at: float


@dataclass(frozen=True)
class _Pending:
    address: str
    nonce: str
    verifier: str
    expires_at: float


@dataclass(frozen=True)
class _Provider:
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    algorithms: frozenset[str]


def role_for_groups(groups: object, mapping: dict[str, Role], default: Role | None = None) -> Role | None:
    """Auditor takes precedence, then the highest mapped role; `default` (None: no access) when none does."""
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        return default
    order = list(Role)
    granted = [mapping[group] for group in groups if isinstance(group, str) and group in mapping]
    # A reviewer may also belong to an operations group. Never combine those grants.
    if Role.AUDITOR in granted:
        return Role.AUDITOR
    return max(granted, key=order.index, default=default)


def _clean_name(value: str) -> str:
    return _UNSAFE_NAME_CHARACTERS.sub("_", value).strip(" ._+-")


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


class OidcClient:
    """One configured IdP: starts logins, completes them, and holds the resulting sessions."""

    def __init__(
        self,
        settings: Settings,
        http: httpx.Client | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.issuer = settings.oidc_issuer.strip()
        self.session_ttl = settings.oidc_session_ttl_seconds
        self.clock = clock
        self._http = http or httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False)
        self._mapping = settings.oidc_role_mapping
        self._default_role = settings.oidc_default_role
        self._lock = threading.Lock()
        self._pending: dict[str, _Pending] = {}
        self._sessions: dict[str, OidcSession] = {}
        self._provider: _Provider | None = None
        self._provider_at = 0.0
        self._discovery_failure: tuple[float, str] | None = None
        self._jwks: jwt.PyJWKSet | None = None
        self._jwks_at = 0.0

    # ─── Login ────────────────────────────────────────────────────────────────

    def begin(self, address: str) -> tuple[str, str]:
        """
        The IdP URL to send the browser to, and the state it must present on the way back.

        Raises OidcBusyError when the table of waiting logins is full, rather than evicting one
        that belongs to someone else.
        """
        provider = self._discover()
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        now = self.clock()
        with self._lock:
            for key in [k for k, v in self._pending.items() if v.expires_at <= now]:
                del self._pending[key]
            own = [k for k, v in self._pending.items() if v.address == address]
            for key in own[: max(0, len(own) - MAX_PENDING_PER_ADDRESS + 1)]:
                del self._pending[key]
            if len(self._pending) >= MAX_PENDING_LOGINS:
                raise OidcBusyError("too many sign-ins in progress")
            self._pending[state] = _Pending(address, nonce, verifier, now + TRANSACTION_TTL_SECONDS)
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.settings.oidc_client_id,
                "redirect_uri": self.settings.oidc_redirect_uri,
                "scope": self.settings.oidc_scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": _pkce_challenge(verifier),
                "code_challenge_method": "S256",
            }
        )
        separator = "&" if "?" in provider.authorization_endpoint else "?"
        return f"{provider.authorization_endpoint}{separator}{query}", state

    def complete(self, code: str, state: str, browser_state: str | None) -> OidcSession:
        """Turn the IdP's redirect back into a session, or raise OidcError and create nothing."""
        if not browser_state or not hmac.compare_digest(state.encode(), browser_state.encode()):
            raise OidcError("state does not match this browser")
        with self._lock:
            pending = self._pending.pop(state, None)
        if pending is None or pending.expires_at <= self.clock():
            raise OidcError("sign-in expired or already used")
        provider = self._discover()
        id_token = self._exchange(provider, code, pending.verifier)
        claims = self._verify(provider, id_token, pending.nonce)
        return self._open_session(claims)

    def _exchange(self, provider: _Provider, code: str, verifier: str) -> str:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.settings.oidc_redirect_uri,
            "client_id": self.settings.oidc_client_id,
            "code_verifier": verifier,
        }
        if self.settings.oidc_client_secret:
            form["client_secret"] = self.settings.oidc_client_secret
        try:
            response = self._http.post(provider.token_endpoint, data=form, headers={"Accept": "application/json"})
            response.raise_for_status()
            id_token = response.json().get("id_token")
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            raise OidcError(f"token exchange failed: {type(exc).__name__}") from None
        if not isinstance(id_token, str) or not id_token:
            raise OidcError("token response has no id_token")
        return id_token

    # ─── ID token validation ──────────────────────────────────────────────────

    def _verify(self, provider: _Provider, id_token: str, nonce: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError:
            raise OidcError("id_token is malformed") from None
        algorithm = header.get("alg")
        if algorithm not in provider.algorithms:
            raise OidcError("id_token uses an unsupported signing algorithm")
        key = self._signing_key(provider, header.get("kid"))
        try:
            claims: dict[str, Any] = jwt.decode(
                id_token,
                key,
                algorithms=[algorithm],
                audience=self.settings.oidc_client_id,
                issuer=self.issuer,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": list(REQUIRED_CLAIMS)},
            )
        except jwt.PyJWTError as exc:
            raise OidcError(f"id_token rejected: {type(exc).__name__}") from None
        subject = claims["sub"]
        if not isinstance(subject, str) or not subject:
            raise OidcError("id_token has no usable subject")
        presented_nonce = claims.get("nonce")
        if not isinstance(presented_nonce, str) or not hmac.compare_digest(presented_nonce.encode(), nonce.encode()):
            raise OidcError("id_token nonce does not match")
        authorized_party = claims.get("azp")
        multiple_audiences = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
        if (authorized_party is None and multiple_audiences) or (
            authorized_party is not None and authorized_party != self.settings.oidc_client_id
        ):
            raise OidcError("id_token authorized party is not this client")
        return claims

    def _signing_key(self, provider: _Provider, key_id: object) -> Any:
        for refresh in (False, True):
            keys = [jwk for jwk in self._key_set(provider, refresh).keys if jwk.public_key_use != "enc"]
            for jwk in keys:
                if jwk.key_id == key_id:
                    return jwk.key
            if key_id is None and len(keys) == 1:
                return keys[0].key
        raise OidcError("no published key matches the id_token")

    def _key_set(self, provider: _Provider, refresh: bool) -> jwt.PyJWKSet:
        now = self.clock()
        with self._lock:
            cached, age = self._jwks, now - self._jwks_at
        if cached is not None and age < JWKS_TTL_SECONDS and not (refresh and age >= JWKS_REFRESH_MINIMUM_SECONDS):
            return cached
        try:
            response = self._http.get(provider.jwks_uri, headers={"Accept": "application/json"})
            response.raise_for_status()
            fresh = jwt.PyJWKSet.from_dict(response.json())
        except (httpx.HTTPError, ValueError, jwt.PyJWTError) as exc:
            raise OidcError(f"signing keys unavailable: {type(exc).__name__}") from None
        with self._lock:
            self._jwks, self._jwks_at = fresh, now
        return fresh

    # ─── Discovery ────────────────────────────────────────────────────────────

    def _discover(self) -> _Provider:
        now = self.clock()
        with self._lock:
            if self._provider is not None and now - self._provider_at < DISCOVERY_TTL_SECONDS:
                return self._provider
            if self._discovery_failure is not None and now < self._discovery_failure[0]:
                raise OidcError(self._discovery_failure[1])
        try:
            provider = self._fetch_provider()
        except OidcError as exc:
            with self._lock:
                self._discovery_failure = (now + DISCOVERY_RETRY_SECONDS, str(exc))
            raise
        with self._lock:
            self._provider, self._provider_at, self._discovery_failure = provider, now, None
        return provider

    def _fetch_provider(self) -> _Provider:
        url = f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"
        try:
            response = self._http.get(url, headers={"Accept": "application/json"})
            response.raise_for_status()
            document = response.json()
            issuer = document["issuer"]
            endpoints = {name: document[name] for name in ("authorization_endpoint", "token_endpoint", "jwks_uri")}
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise OidcError(f"discovery failed: {type(exc).__name__}") from None
        if issuer != self.issuer:
            raise OidcError("discovery document names a different issuer")
        for name, endpoint in endpoints.items():
            if not isinstance(endpoint, str) or oidc_url_problem(endpoint):
                raise OidcError(f"discovery {name} is not an https URL")
        for name in ("token_endpoint", "jwks_uri"):
            if not self._trusts_endpoint(endpoints[name]):
                raise OidcError(f"discovery {name} is not on the issuer's host or uses another scheme")
        advertised = document.get("id_token_signing_alg_values_supported")
        algorithms = ALGORITHMS & set(advertised) if isinstance(advertised, list) else {"RS256"}
        if not algorithms:
            raise OidcError("the IdP signs ID tokens with no supported algorithm")
        return _Provider(algorithms=frozenset(algorithms), **endpoints)

    def _trusts_endpoint(self, endpoint: str) -> bool:
        """The issuer's scheme (so https never drops to http) and, unless opted out, its host or a subdomain."""
        issuer, target = urlsplit(self.issuer), urlsplit(endpoint)
        if target.scheme != issuer.scheme:
            return False
        if self.settings.oidc_allow_cross_host_endpoints:
            return True
        host, parent = (target.hostname or "").lower(), (issuer.hostname or "").lower()
        return host == parent or host.endswith(f".{parent}")

    # ─── Sessions ─────────────────────────────────────────────────────────────

    def _open_session(self, claims: dict[str, Any]) -> OidcSession:
        role = role_for_groups(claims.get(self.settings.oidc_groups_claim), self._mapping, self._default_role)
        if role is None:
            raise OidcAccessDeniedError(claims["sub"])
        principal = Principal(name=self._display_name(claims), role=role, source="oidc")
        now = self.clock()
        session = OidcSession(
            id=secrets.token_urlsafe(32),
            csrf_token=secrets.token_urlsafe(32),
            principal=principal,
            subject=claims["sub"],
            expires_at=now + self.session_ttl,
        )
        with self._lock:
            for key in [k for k, v in self._sessions.items() if v.expires_at <= now]:
                del self._sessions[key]
            own = [k for k, v in self._sessions.items() if v.subject == session.subject]
            for key in own[: max(0, len(own) - MAX_SESSIONS_PER_SUBJECT + 1)]:
                del self._sessions[key]
            while len(self._sessions) >= MAX_SESSIONS:
                del self._sessions[next(iter(self._sessions))]
            self._sessions[session.id] = session
        return session

    def _display_name(self, claims: dict[str, Any]) -> str:
        """
        The audit name: the name claim when it is already safe, so a name that is unique at the IdP
        stays readable. Anything else (cleaned, cut short, or the subject) ends in `~` and a hash
        of the subject. Cleaning never emits `~`, so no claim can spell another account's suffixed name.
        """
        claim = claims.get(self.settings.oidc_name_claim)
        if isinstance(claim, str) and claim:
            cleaned = _clean_name(claim)
            if cleaned == claim and len(claim) <= MAX_NAME_CHARS:
                return f"{NAME_PREFIX}{claim}"
        else:
            cleaned = ""
        tag = f"~{hashlib.sha256(claims['sub'].encode()).hexdigest()[:NAME_TAG_CHARS]}"
        base = (cleaned or _clean_name(claims["sub"]) or "unknown")[: MAX_NAME_CHARS - len(tag)]
        return f"{NAME_PREFIX}{base}{tag}"

    def session(self, session_id: str | None) -> OidcSession | None:
        """The live session behind a cookie value, or None; an expired one is forgotten."""
        if not session_id:
            return None
        with self._lock:
            session = self._sessions.get(session_id)
            if session is not None and session.expires_at <= self.clock():
                del self._sessions[session_id]
                return None
        return session

    def end(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)
