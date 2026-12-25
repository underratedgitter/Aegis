"""Aegis control plane with authentication, rate limiting, and structured responses."""

from __future__ import annotations

import asyncio
import contextvars
import csv
import io
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from contextvars import ContextVar
from dataclasses import asdict
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from statistics import mean
from typing import TYPE_CHECKING, Any

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, REGISTRY, generate_latest
from starlette.concurrency import run_in_threadpool

from aegis import __version__
from aegis.agent import LLM_BREAKER_COOLDOWN_SECONDS, LLM_BREAKER_FAILURES, AgentInvestigator
from aegis.ai_providers import ai_destination, check_ca_file
from aegis.alertmanager import scrub_incident
from aegis.auth import AuthFailureLimiter, bearer_header, presented_token, token_matches
from aegis.breaker import CircuitBreaker
from aegis.database import open_store
from aegis.errors import error_summary
from aegis.http_security import (
    DOCS_CSP,
    UI_CSP,
    BodyLimitMiddleware,
    HostCheckMiddleware,
    SecurityHeadersMiddleware,
    internal_error_response,
    request_id,
)
from aegis.leadership import LeaderElection
from aegis.license import LicenseStatus, license_status
from aegis.logging_utils import QueryRedactingFilter, configure_logging, log_safe
from aegis.models import (
    AlertmanagerWebhook,
    ApprovalRequest,
    ApprovalResponse,
    ApproverRequest,
    BatchApprovalRequest,
    ChaosRequest,
    ChaosResponse,
    ExecuteRequest,
    ExecuteResponse,
    HealthResponse,
    InvestigateResponse,
    Investigation,
    MetricSnapshot,
    NotificationTestRequest,
    NotificationWindowsRequest,
    OverviewResponse,
    PrincipalCreateRequest,
    ReadyResponse,
    ResolveRequest,
    Runbook,
    ServiceStatus,
    TelemetryStatus,
    approved_revision,
    recommendation_revision,
)
from aegis.notifications import DESTINATIONS, EVENT_RESOLVED, WebhookNotifier
from aegis.oidc import (
    CSRF_HEADER,
    LOGIN_HINT_HEADER,
    SESSION_COOKIE,
    TRANSACTION_COOKIE,
    TRANSACTION_TTL_SECONDS,
    OidcAccessDeniedError,
    OidcBusyError,
    OidcClient,
    OidcError,
    OidcSession,
)
from aegis.postmortem import render_postmortem
from aegis.rbac import (
    MAX_TOKEN_LENGTH,
    ROLE_PERMISSIONS,
    TOKEN_PREFIX,
    VERIFIED_SOURCES,
    Permission,
    Principal,
    Role,
    hash_token,
    new_token,
)
from aegis.redact import redact_text
from aegis.remediation import (
    RemediationError,
    RemediationExecutor,
    effective_recommendation,
    no_remediation_reason,
)
from aegis.selfmetrics import ControlPlaneCollector
from aegis.settings import Settings, pause_window_problems
from aegis.setup import SetupCatalogRequest, build_catalog_toml, loki_check, prometheus_check
from aegis.storage import (
    CLOSED_STATUSES,
    DATABASE_ERRORS,
    DEFAULT_EVENT_LIMIT,
    INTEGRITY_ERRORS,
    utc_now,
)
from aegis.supervisor import EngineStatus, SupervisedEngine
from aegis.telemetry import Telemetry

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable, Iterator

logger = configure_logging("aegis-control-plane")
# The access log would otherwise record the OIDC authorization code and state in /auth/callback?....
logging.getLogger("uvicorn.access").addFilter(QueryRedactingFilter({"/auth/callback"}))
settings = Settings()
settings.ensure_dirs()
store = open_store(settings)
telemetry = Telemetry(settings)
notifier = WebhookNotifier(settings, history=store.record_notification_delivery)


def _restore_notification_state() -> None:
    """Apply persisted pause flags and saved quiet hours before the worker starts."""
    for destination, paused in store.notification_pauses().items():
        notifier.set_paused(destination, paused)
    for destination, windows in store.notification_windows().items():
        if destination in DESTINATIONS:
            notifier.set_pause_windows(destination, windows)
llm_breaker = CircuitBreaker("llm", LLM_BREAKER_FAILURES, LLM_BREAKER_COOLDOWN_SECONDS)
agent = AgentInvestigator(settings, store, telemetry, llm_breaker=llm_breaker)


def _older_than_any_run(extra_seconds: int = 0) -> str:
    grace = max(RECOVERY_GRACE_SECONDS, 10 * settings.remediation_timeout_seconds)
    return (datetime.now(UTC) - timedelta(seconds=grace + extra_seconds)).isoformat()


def _recover_stale_executions() -> None:
    """Take over the fixes a crashed replica left behind, never one a live replica may be running.

    The leader does this before every cycle: a replica that crashes without having led causes no
    promotion, and right after a promotion the crashed run is still too recent to take over.
    """
    store.recover_interrupted_executions(stale_before=_older_than_any_run())


def _recover_after_failover() -> None:
    """Finish what the previous leader left behind. A single process does all of this at startup."""
    verifications_before = _older_than_any_run(settings.remediation_verify_seconds)
    store.withdraw_unverifiable_approvals()
    store.rewrite_alert_incidents(scrub_incident)
    remediation.resume_verifications(stale_before=verifications_before)


engine = SupervisedEngine(
    settings,
    store,
    telemetry,
    breakers={
        "prometheus": telemetry.prometheus_breaker,
        "loki": telemetry.loki_breaker,
        "llm": llm_breaker,
    },
    notifier=notifier,
    # Replicas of one shared database elect a leader for the engine; one process needs no election.
    election=LeaderElection(store, settings.leader_lease_seconds) if store.shared else None,
    on_promoted=_recover_after_failover,
    on_lead=_recover_stale_executions,
)

# One investigator for manual and automatic investigations, so they share the LLM breaker.
engine.agent = agent
REGISTRY.register(ControlPlaneCollector(store, engine))

# ─── Audit Log ────────────────────────────────────────────────────────────────

# Who is calling, for audit entries written while a protected request is handled.
_audit_origin: ContextVar[tuple[str | None, str | None]] = ContextVar(
    "audit_origin", default=(None, None)
)
# The principal behind the current request, so an audit entry names it even when the
# endpoint does not mention the actor in its detail.
_audit_principal: ContextVar[str | None] = ContextVar("audit_principal", default=None)
# How the current request authenticated ("token", "oidc" or "shared_key"), so an audit entry that
# names an approver can say whether that name was proven by the credential.
_audit_source: ContextVar[str | None] = ContextVar("audit_source", default=None)
# The IdP subject behind a single sign-on session: a display name can be shared or changed, the
# subject cannot.
_audit_subject: ContextVar[str | None] = ContextVar("audit_subject", default=None)


async def _bind_audit_origin(request: Request) -> None:
    """Remember the caller's address and request ID for this request's audit entries.

    Async on purpose: a sync dependency runs in a copied context, so what it set would
    not reach the endpoint.
    """
    client_ip = request.client.host if request.client else None
    _audit_origin.set((client_ip, getattr(request.state, "request_id", None)))


def _audit(action: str, detail: dict[str, Any]) -> None:
    """Durably record an audit event with the caller's address and request ID when known.

    The action it records has already happened, so a database error is logged loudly
    rather than turned into a failed response.
    """
    try:
        _write_audit(action, detail)
    except DATABASE_ERRORS:
        logger.exception("audit entry %s could not be written: %s", log_safe(action), log_safe(detail))


def _write_audit(action: str, detail: dict[str, Any]) -> int:
    client_ip, request_id = _audit_origin.get()
    principal = _audit_principal.get()
    if principal is not None and "principal" not in detail:
        detail = {**detail, "principal": principal}
    subject = _audit_subject.get()
    if subject is not None and "sub" not in detail:
        detail = {**detail, "sub": subject}
    if "approver" in detail and "actor_verified" not in detail:
        detail = {**detail, "actor_verified": _audit_source.get() in VERIFIED_SOURCES}
    return store.add_audit(action, detail, client_ip=client_ip, request_id=request_id)



remediation = RemediationExecutor(
    settings, store, telemetry=telemetry, audit=_audit, notifier=notifier
)


# ─── Rate Limiting ────────────────────────────────────────────────────────────

_rate_limits: dict[str, list[float]] = {}
_rate_limit_lock = threading.Lock()
# A run or verification older than this is a crashed replica's, never a live one's.
RECOVERY_GRACE_SECONDS = 300
RATE_LIMIT_WINDOW = settings.rate_limit_window
RATE_LIMIT_MAX_REQUESTS = settings.rate_limit_max
RATE_LIMIT_MUTATION_MAX_REQUESTS = settings.rate_limit_mutation_max
# Health probes, scrapes and the static UI are cheap and polled by machines, so they are
# not counted; they would otherwise eat the budget the operator's own clicks need.
RATE_LIMIT_EXEMPT_PATHS = frozenset({"/", "/healthz", "/readyz", "/metrics"})
RATE_LIMIT_EXEMPT_PREFIX = "/static/"
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _rate_limit_key(principal: Principal | None, client_ip: str) -> str:
    """
    Whose budget a request spends.

    A named principal has one budget wherever it connects from, so people behind one NAT
    or proxy address, and one person with several tabs, do not trip each other. The shared
    key is one credential for any number of people, so it stays per address; so does
    everything unauthenticated or failing authentication, which keeps guessed tokens on
    the address budget instead of giving each guess a fresh one.
    """
    if principal is None:
        return client_ip
    if principal.source == "token":
        return f"principal:{principal.id}"
    return f"{principal.source}:{client_ip}"


def _check_rate_limit(client_ip: str, mutation: bool = False) -> None:
    """
    Allow at most RATE_LIMIT_MAX_REQUESTS reads or RATE_LIMIT_MUTATION_MAX_REQUESTS
    mutations per client per window; `client_ip` is the key from `_rate_limit_key`.

    Reads and mutations have separate budgets, so a few tabs polling the API cannot
    lock an operator out of Approve and Execute. Buckets that fall empty are dropped
    so a long-running control plane does not accumulate one list per client it has
    ever seen. The window is measured on the monotonic clock: a wall-clock
    step must not unlock or lock out clients.
    """
    limit = RATE_LIMIT_MUTATION_MAX_REQUESTS if mutation else RATE_LIMIT_MAX_REQUESTS
    bucket = f"mutation:{client_ip}" if mutation else client_ip
    now = time.monotonic()
    with _rate_limit_lock:
        recent = [t for t in _rate_limits.get(bucket, []) if now - t < RATE_LIMIT_WINDOW]
        if len(recent) >= limit:
            _rate_limits[bucket] = recent
            raise HTTPException(status_code=429, detail="Rate limit exceeded.")
        recent.append(now)
        _rate_limits[bucket] = recent

        # Evict clients that have gone quiet for a full window.
        if len(_rate_limits) > 1024:
            for ip in [k for k, v in _rate_limits.items() if not v or now - v[-1] >= RATE_LIMIT_WINDOW]:
                del _rate_limits[ip]


# ─── Authentication ───────────────────────────────────────────────────────────

API_KEY = settings.api_key
# What the control plane presents to services' admin APIs; services never see API_KEY.
SERVICE_KEY = settings.service_key
# Optional credential for /metrics only; empty leaves the scrape open, as before.
METRICS_TOKEN = settings.metrics_token.strip()
_auth_failures = AuthFailureLimiter(settings.auth_fail_max, settings.auth_fail_window)
# Anyone can call /auth/callback, so each address may write only this many sign-in failures to the
# audit log per window; the rest are only logged.
_login_failure_audits = AuthFailureLimiter(settings.auth_fail_max, settings.auth_fail_window)
# The shared key authenticates as this admin principal; named principals live in SQLite.
SHARED_KEY_PRINCIPAL = "operator"
# Single sign-on for the control room; None (and every /auth route a 404) unless configured.
oidc_client: OidcClient | None = OidcClient(settings) if settings.oidc_issuer.strip() else None


def _warn_if_unauthenticated() -> None:
    """Make demo mode impossible to miss in the logs of a real deployment."""
    if not API_KEY:
        logger.warning(
            "SECURITY WARNING: AEGIS_API_KEY is not set. Every /api endpoint (incidents, logs, "
            "metrics, approve, execute, audit) is open to anyone who can reach this port, and "
            "fault injection is disabled. Set AEGIS_API_KEY before exposing Aegis beyond localhost."
        )


def _license_status() -> LicenseStatus:
    return license_status(settings.license_key, store.trial_started_at(), datetime.now(UTC))


def _log_license() -> None:
    """Start the trial clock on the first run and say where this installation stands."""
    status = _license_status()
    logger.log(logging.WARNING if status.attention else logging.INFO, "License: %s", log_safe(status.message))


def _log_ai_destination() -> None:
    """Refuse to start with an unusable gateway certificate file, and say where AI requests go."""
    check_ca_file(settings)
    logger.info("%s", log_safe(ai_destination(settings).message))


async def verify_api_key(request: Request) -> None:
    """
    Authenticate the caller and remember the principal for permission checks.

    When AEGIS_API_KEY is unset the check is a no-op, which keeps the local demo
    runnable with no configuration. When it is set, ``AEGIS_API_KEY`` is an admin
    credential and a named principal's token grants exactly its role's permissions.
    A client that keeps presenting wrong tokens is locked out with 429 for the rest
    of the failure window.
    """
    if not API_KEY:
        return
    client = _client_address(request)
    _refuse_locked_out(client)
    token = presented_token(request.headers.get("Authorization", ""))
    principal = await _token_principal(request, token)
    if principal is None and token is None:
        # A session cookie is only consulted when no bearer token was offered, so a wrong
        # token is never rescued by a cookie and never counts as a missing one.
        principal = _session_principal(request)
    if principal is not None:
        request.state.principal = principal
        _audit_principal.set(principal.name)
        _audit_source.set(principal.source)
        session: OidcSession | None = getattr(request.state, "oidc_session", None)
        _audit_subject.set(session.subject if session else None)
        return
    if token is not None:
        _auth_failures.record_failure(client)
    raise HTTPException(
        status_code=401,
        detail="Invalid or missing API key.",
        headers={LOGIN_HINT_HEADER: "/auth/login"} if oidc_client else None,
    )


def _session_principal(request: Request) -> Principal | None:
    """
    The principal of a single sign-on session cookie, or None.

    A cookie is sent by the browser on its own, so a write made with one must also carry
    the session's CSRF token in a header that a cross-site page cannot set. A bad or
    expired cookie is simply unauthenticated: it is not a guessed key, so no lockout.
    """
    session = _oidc_session(request)
    if session is None:
        return None
    if request.method not in READ_METHODS:
        _require_csrf_token(request, session)
    request.state.oidc_session = session
    return session.principal


def _oidc_session(request: Request) -> OidcSession | None:
    if oidc_client is None:
        return None
    return oidc_client.session(request.cookies.get(SESSION_COOKIE))


def _require_csrf_token(request: Request, session: OidcSession) -> None:
    if not token_matches(request.headers.get(CSRF_HEADER, ""), session.csrf_token):
        raise HTTPException(status_code=403, detail="Missing or invalid CSRF token.")


def _client_address(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _refuse_locked_out(client: str) -> None:
    retry_after = _auth_failures.retry_after(client)
    if retry_after:
        raise HTTPException(
            status_code=429,
            detail="Too many failed authentication attempts.",
            headers={"Retry-After": str(retry_after)},
        )


async def _token_principal(request: Request, token: str | None) -> Principal | None:
    """
    The principal behind the presented token, looked up once per request.

    The rate-limit middleware resolves it first, to key the budget on who is calling; this
    reuses that answer. The lookup takes the store lock, so it runs off the event loop: a
    slow or busy database must delay this request, not every request.
    """
    if token is None:
        return None
    if not hasattr(request.state, "token_principal"):
        request.state.token_principal = await run_in_threadpool(_principal_for_token, token)
    principal: Principal | None = request.state.token_principal
    return principal


def _principal_for_token(token: str) -> Principal | None:
    """
    The principal a bearer token identifies, or None when it identifies none.

    The shared key is always the admin credential. Named tokens are looked up by their
    SHA-256 hash, so a stolen database contains no usable credential. An unknown role
    (for example, written by a newer build) is refused rather than treated as admin.
    """
    if len(token) > MAX_TOKEN_LENGTH:
        return None
    if token_matches(token, API_KEY):
        return Principal(name=SHARED_KEY_PRINCIPAL, role=Role.ADMIN, source="shared_key")
    row = store.principal_by_token_hash(hash_token(token))
    if row is None:
        return None
    try:
        role = Role(row["role"])
    except ValueError:
        return None
    return Principal(id=row["id"], name=row["name"], role=role, source="token")


def require(permission: Permission) -> Callable[[Request], Principal | None]:
    """
    Deny the request unless the authenticated principal's role grants this permission.

    With no key configured the demo is deliberately open: there is no principal to
    check, matching the documented demo behaviour. Named principals cannot exist in
    that mode, because creating one requires the shared key.
    """

    def dependency(request: Request) -> Principal | None:
        principal: Principal | None = getattr(request.state, "principal", None)
        if principal is None:
            return None
        if not principal.can(permission):
            raise HTTPException(
                status_code=403,
                detail=f"Role '{principal.role.value}' does not allow {permission.value}.",
            )
        return principal

    return dependency


def _subject(http_request: Request) -> dict[str, str]:
    """The IdP subject of a single sign-on caller, for the records that name an approver."""
    session: OidcSession | None = getattr(http_request.state, "oidc_session", None)
    return {"sub": session.subject} if session else {}


def _actor(http_request: Request, requested: str) -> tuple[str, bool]:
    """
    Who is acting, and whether the credential proves it.

    A named principal's token is authoritative over the request body. The shared key
    (and the open demo) cannot tell operators apart, so the typed name is kept but
    marked unverified.
    """
    principal: Principal | None = getattr(http_request.state, "principal", None)
    if principal is None:
        return requested, False
    if principal.source in VERIFIED_SOURCES:
        return principal.name, True
    return requested or principal.name, False


# Reads expose incident history, logs and metrics, so they need at least the viewer role.
INCIDENTS = [Depends(verify_api_key), Depends(require(Permission.INCIDENTS_READ))]
READ = [Depends(verify_api_key), Depends(require(Permission.READ))]
DESTINATION_PATTERN = "^(" + "|".join(DESTINATIONS) + ")$"
AUDIT = [Depends(verify_api_key), Depends(require(Permission.AUDIT_READ))]
INVESTIGATE = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.INVESTIGATE)),
]
RESOLVE = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.RESOLVE)),
]
INGEST = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.INGEST)),
]
ENGINE_RUN = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.ENGINE_RUN)),
]
APPROVE = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.APPROVE)),
]
EXECUTE = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.EXECUTE)),
]
NOTIFICATIONS = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.NOTIFICATIONS)),
]
CHAOS = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.CHAOS)),
]
PRINCIPALS = [
    Depends(_bind_audit_origin),
    Depends(verify_api_key),
    Depends(require(Permission.PRINCIPALS)),
]


# ─── App Setup ────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    _warn_if_unauthenticated()
    _restore_notification_state()
    _log_license()
    _log_ai_destination()
    notifier.start()
    if not store.shared:
        store.recover_interrupted_executions()
        store.withdraw_unverifiable_approvals()
        store.rewrite_alert_incidents(scrub_incident)
        remediation.resume_verifications()
    engine.start()
    try:
        yield
    finally:
        # Stop the engine first so no background thread is writing when the database closes.
        try:
            engine.stop()
        finally:
            # Verification threads read telemetry and write the store, so they stop first.
            remediation.close()
            # Flush queued notifications before the process exits; never let them block shutdown.
            notifier.stop()
            agent.close()
            engine.agent.close()
            telemetry.close()
            store.close()


app = FastAPI(title="Aegis SRE Copilot", version=__version__, lifespan=lifespan, docs_url="/docs", redoc_url="/redoc")
static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=static_dir), name="static")


# Innermost on purpose: a body-limit error raised while the route reads the body
# only becomes a 413 if nothing between it and FastAPI wraps the receive channel.
app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)


async def _caller_for_rate_limit(request: Request, client_ip: str) -> Principal | None:
    """
    The authenticated principal to bill, or None to bill the address.

    A client in the failed-key lockout is not looked up: `verify_api_key` refuses it
    with 429 before touching the database, and so does this.
    """
    if not API_KEY or _auth_failures.retry_after(client_ip):
        return None
    return await _token_principal(
        request, presented_token(request.headers.get("Authorization", ""))
    )


def _rate_limit_exempt(path: str) -> bool:
    return path in RATE_LIMIT_EXEMPT_PATHS or path.startswith(RATE_LIMIT_EXEMPT_PREFIX)


@app.middleware("http")
async def request_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    rid = request_id(request.headers.get("X-Request-Id"))
    request.state.request_id = rid
    client_ip = request.client.host if request.client else "unknown"
    try:
        if not _rate_limit_exempt(request.url.path):
            principal = await _caller_for_rate_limit(request, client_ip)
            _check_rate_limit(
                _rate_limit_key(principal, client_ip), mutation=request.method not in READ_METHODS
            )
    except HTTPException as exc:
        # Middleware runs outside FastAPI's exception handlers, so a raised
        # HTTPException here surfaced as a 500 instead of the intended 429.
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers={"X-Request-Id": rid})
    response = await call_next(request)
    response.headers["X-Request-Id"] = rid
    return response


def _install_hardening(application: FastAPI, cfg: Settings) -> None:
    """
    Add the request/response guards; the last one added is the outermost.

    Security headers wrap everything, so CORS preflights and 413s carry them too.
    The Host header is checked first of the guards: a page that DNS-rebinds its own
    name to this address reaches the API with that name in Host, and is refused. Only
    /metrics skips that check, because Prometheus scrapes a pod by IP; its token still applies.
    CORS sits outside the body limit so browsers can read a 413. With no
    AEGIS_CORS_ORIGINS there is no CORS middleware and browsers keep their
    same-origin default. Aegis authenticates with a bearer token, not cookies,
    so credentials stay off.
    """
    application.add_middleware(
        HostCheckMiddleware, allowed_hosts=list(cfg.allowed_hosts), exempt_paths=("/metrics",)
    )
    if cfg.cors_origins:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "X-Request-Id"],
            expose_headers=["X-Request-Id", "Retry-After"],
            max_age=600,
        )
    application.add_middleware(
        SecurityHeadersMiddleware, csp=UI_CSP, path_csp={"/docs": DOCS_CSP, "/redoc": DOCS_CSP}
    )
    application.add_exception_handler(Exception, internal_error_response)


_install_hardening(app, settings)


# ─── Health & Overview ────────────────────────────────────────────────────────

@app.get("/", response_class=FileResponse)
def index() -> FileResponse:
    return FileResponse(static_dir / "index.html")


@app.get("/healthz", response_model=HealthResponse)
async def healthz() -> HealthResponse | JSONResponse:
    """
    Liveness: 503 only when the engine is wedged, so the orchestrator restarts it.

    Async so it needs no thread-pool slot, and it touches neither the database nor the
    backends: a telemetry outage must not restart a healthy process.
    """
    if (reason := engine.wedged()) is not None:
        return JSONResponse(
            status_code=503,
            content={"status": "unhealthy", "service": "aegis-control-plane", "reason": reason},
        )
    return HealthResponse(status="ok", service="aegis-control-plane")


@app.get("/readyz", response_model=ReadyResponse)
def readyz() -> ReadyResponse | JSONResponse:
    """
    Readiness: 503 if the database is broken or the engine is stopped or stalled.

    A failing engine with a fresh heartbeat, and Prometheus/Loki outages, only degrade it.
    It makes no outbound calls: backend health is the circuit breakers' last verdict.
    """
    engine_status = engine.status()
    checks: dict[str, str] = {"database": "ok", "engine": engine_status.state}
    if engine_status.reason:
        checks["engine_reason"] = engine_status.reason
    try:
        store.ping()
    except DATABASE_ERRORS:
        logger.exception("readiness: database check failed")
        checks["database"] = "error"
    # Cached state only: a probe that queried the backends would outlast the kubelet's
    # timeout exactly when they hang. The breakers record what the engine and API saw.
    checks["prometheus"] = _breaker_check(telemetry.prometheus_breaker)
    checks["loki"] = _breaker_check(telemetry.loki_breaker)
    if checks["database"] != "ok" or engine_status.state in {"stopped", "stalled"}:
        status = "unavailable"
    elif "unavailable" in checks.values() or engine_status.state == "degraded":
        status = "degraded"
    else:
        status = "ok"
    body = ReadyResponse(status=status, service="aegis-control-plane", checks=checks)
    if status == "unavailable":
        return JSONResponse(status_code=503, content=body.model_dump())
    return body


def _breaker_check(breaker: CircuitBreaker) -> str:
    return "ok" if breaker.snapshot().state == "closed" else "unavailable"


@app.get("/api/engine/status", response_model=EngineStatus, dependencies=READ)
def engine_status() -> EngineStatus:
    """Engine heartbeat (last success, last error, consecutive failures) and backend breakers."""
    return engine.status()


@app.get("/api/notifications/status", dependencies=READ)
def notifications_status() -> dict[str, Any]:
    """Per-destination delivery health without exposing endpoint URLs or credentials."""
    return notifier.status()


@app.get("/api/notifications/history", dependencies=READ)
def notifications_history(
    limit: int = Query(20, ge=1, le=100),
    destination: str | None = Query(None, pattern=DESTINATION_PATTERN),
    result: str | None = Query(None, pattern="^(delivered|failed|dropped)$"),
    since: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    until: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
) -> dict[str, Any]:
    """Recent delivery outcomes for the Settings log; no payloads or endpoints."""
    return {
        "deliveries": store.notification_deliveries(
            limit,
            destination=destination,
            result=result,
            since=since,
            until=until,
        )
    }


@app.get("/api/notifications/history/export", dependencies=READ)
def export_notifications_history(
    limit: int = Query(100, ge=1, le=100),
    destination: str | None = Query(None, pattern=DESTINATION_PATTERN),
    result: str | None = Query(None, pattern="^(delivered|failed|dropped)$"),
    since: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    until: str | None = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
) -> Response:
    """Download the filtered delivery log as CSV; no payloads or endpoint details."""
    rows = store.notification_deliveries(
        limit,
        destination=destination,
        result=result,
        since=since,
        until=until,
    )
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer,
        fieldnames=("id", "at", "destination", "event", "result", "incident_id"),
        extrasaction="ignore",
    )
    writer.writeheader()
    writer.writerows(rows)
    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="aegis-notification-history.csv"'
        },
    )


@app.post("/api/notifications/history/clear", dependencies=NOTIFICATIONS)
def clear_notifications_history() -> dict[str, int]:
    """Clear the delivery log; this is separate from the append-only audit trail."""
    cleared = store.clear_notification_deliveries()
    _audit("notification_history_clear", {"cleared": cleared})
    return {"cleared": cleared}


@app.post("/api/notifications/test", dependencies=NOTIFICATIONS)
def test_notification(request: NotificationTestRequest) -> dict[str, Any]:
    """Queue a synthetic test delivery; PagerDuty receives a resolve, not a trigger."""
    queued = notifier.test(request.destination)
    if not queued:
        raise HTTPException(
            status_code=409, detail="No configured, unpaused notification destination"
        )
    _audit("notification_test", {"destination": request.destination, "queued": queued})
    return {"queued": queued}


@app.post("/api/notifications/resume-all", dependencies=NOTIFICATIONS)
def resume_all_notifications() -> dict[str, Any]:
    """Resume every configured destination and persist the change."""
    resumed = notifier.resume_all()
    if not resumed:
        raise HTTPException(
            status_code=409, detail="No configured notification destinations"
        )
    for destination in resumed:
        store.set_notification_paused(destination, False)
    _audit("notification_resume_all", {"destinations": resumed})
    return notifier.status()


@app.post("/api/notifications/{destination}/windows", dependencies=NOTIFICATIONS)
def set_notification_windows(
    destination: str, request: NotificationWindowsRequest
) -> dict[str, Any]:
    """Save or reset one destination's daily quiet windows; they apply immediately."""
    if destination not in DESTINATIONS:
        raise HTTPException(status_code=404, detail="Unknown notification destination")
    if request.reset:
        store.set_notification_windows(destination, None)
        notifier.reset_pause_windows(destination)
        _audit("notification_windows_reset", {"destination": destination})
        return notifier.status()
    problems = pause_window_problems(request.windows, "windows")
    if problems:
        raise HTTPException(status_code=422, detail=problems[0])
    store.set_notification_windows(destination, request.windows.strip())
    notifier.set_pause_windows(destination, request.windows)
    _audit(
        "notification_windows_update",
        {
            "destination": destination,
            "windows": notifier.pause_window_labels(destination),
        },
    )
    return notifier.status()


def _set_notification_paused(destination: str, paused: bool) -> dict[str, Any]:
    if destination not in DESTINATIONS:
        raise HTTPException(status_code=404, detail="Unknown notification destination")
    if not notifier.is_configured(destination):
        raise HTTPException(status_code=409, detail="Notification destination is not configured")
    store.set_notification_paused(destination, paused)
    notifier.set_paused(destination, paused)
    _audit(
        "notification_pause" if paused else "notification_resume",
        {"destination": destination},
    )
    return notifier.status()


@app.post("/api/notifications/{destination}/pause", dependencies=NOTIFICATIONS)
def pause_notification(destination: str) -> dict[str, Any]:
    return _set_notification_paused(destination, True)


@app.post("/api/notifications/{destination}/resume", dependencies=NOTIFICATIONS)
def resume_notification(destination: str) -> dict[str, Any]:
    return _set_notification_paused(destination, False)


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics(request: Request) -> Response:
    """Prometheus exposition of the control plane's own health."""
    if METRICS_TOKEN:
        client = _client_address(request)
        _refuse_locked_out(client)
        token = presented_token(request.headers.get("Authorization", ""))
        if token is None or not token_matches(token, METRICS_TOKEN):
            if token is not None:
                _auth_failures.record_failure(client)
            raise HTTPException(
                status_code=401,
                detail="Invalid or missing metrics token.",
                headers={"WWW-Authenticate": "Bearer"},
            )
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


# The overview polls Prometheus, Loki and every service's admin API as well as the
# database, and every open dashboard asks for it each poll interval. One answer is
# shared for a poll interval, and dropped as soon as anything is written to the store.
_overview_cache: dict[str, tuple[float, int, OverviewResponse]] = {}
_overview_lock = threading.Lock()


@app.get("/api/overview", response_model=OverviewResponse, dependencies=READ)
def overview() -> OverviewResponse:
    # One caller computes while the rest wait for its answer, instead of all of them
    # querying the backends at once.
    with _overview_lock:
        # Read before building, so a write that lands during the build invalidates the answer.
        changes = store.change_count
        cached = _overview_cache.get("overview")
        if (
            cached
            and cached[1] == changes
            and time.monotonic() - cached[0] < settings.poll_seconds
        ):
            return cached[2]
        fresh = _build_overview()
        # Stamped after the build: a slow backend must not hand back an answer that is
        # already a poll interval old, which would make every waiting caller rebuild it.
        _overview_cache["overview"] = (time.monotonic(), changes, fresh)
        return fresh


def _build_overview() -> OverviewResponse:
    recent, _ = store.query_incidents(limit=12)
    counts = store.incident_status_counts()
    total = sum(counts.values())
    durations = store.resolved_durations()
    return OverviewResponse(
        incidents=_summaries(recent),
        open_incidents=sum(n for status, n in counts.items() if status not in CLOSED_STATUSES),
        mttr_seconds=round(mean(durations), 2) if durations else None,
        resolved_incidents=len(durations),
        agent_assisted_rate=round(store.investigated_count() / total, 2) if total else None,
        slos=[slo.model_dump()] if (slo := telemetry.slo_snapshot()) else [],
        services=_catalog_service_statuses(),
        telemetry={"prometheus": _prometheus_status(), "loki": telemetry.loki_status()},
    )


# ─── Incidents (list, export, and batch BEFORE /{id} routes) ──────────────────

CSV_CHUNK_BYTES = 64 * 1024

@app.get("/api/incidents", dependencies=INCIDENTS)
def list_incidents(page: int = Query(1, ge=1), limit: int = Query(50, ge=1, le=200), status: str | None = Query(None, max_length=64), severity: str | None = Query(None, max_length=64), search: str | None = Query(None, max_length=200)) -> dict[str, Any]:
    """One page of incident summaries (no evidence history); GET /api/incidents/{id} has the rest."""
    incidents, total = store.query_incidents(
        status=status, severity=severity, search=search, offset=(page - 1) * limit, limit=limit
    )
    return {"incidents": _summaries(incidents), "pagination": {"page": page, "limit": limit, "total": total, "pages": (total + limit - 1) // limit}}


@app.get("/api/incidents/export", dependencies=INCIDENTS)
def export_incidents(
    export_format: str = Query("json", alias="format", pattern="^(json|csv)$"),
) -> Any:
    """Every incident, streamed in batches so a large history is never held in memory."""
    if export_format == "csv":
        return StreamingResponse(_incidents_csv(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=incidents.csv"})
    return StreamingResponse(_incidents_json(), media_type="application/json")


RECOMMENDATION_CHANGED = "The recommendation changed after it was reviewed; review it again before approving"


def _approve_reviewed(
    incident_id: str, revision: str, request: ApproverRequest, http_request: Request, message: str
) -> str:
    """Approve one incident at the recommendation revision a person reviewed; returns the approver.

    Raises:
        HTTPException: 404 unknown incident, 409 nothing to approve or the recommendation is no
            longer the reviewed one, 400 the action is not permitted.
    """
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    if incident["status"] != "recommendation_pending":
        raise HTTPException(status_code=409, detail="Incident has no pending recommendation")
    if reason := no_remediation_reason(incident, settings.catalog):
        raise HTTPException(status_code=409, detail=reason)
    recommendation = remediation.reviewable(incident["data"].get("recommendation"))
    if recommendation_revision(recommendation) != revision:
        raise HTTPException(status_code=409, detail=RECOMMENDATION_CHANGED)
    try:
        remediation.ensure_permitted(recommendation)
        # One that cannot run as configured has no destination to approve.
        effective_recommendation(recommendation, remediation.settings)
    except RemediationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    approver, verified = _actor(http_request, request.approver)
    approval = {
        "approver": approver,
        "actor_verified": verified,
        **_subject(http_request),
        "approved_at": utc_now(),
        "recommendation": recommendation,
        "recommendation_revision": revision,
    }
    # Atomic: refused if another approval or an investigation got in since the read above, while
    # evidence appended since then is kept.
    if not store.merge_incident(
        incident_id,
        {"approval": approval, "recommendation": recommendation},
        status="approved",
        only_if_status={"recommendation_pending"},
        only_if=lambda current: recommendation_revision(
            remediation.reviewable(current["data"].get("recommendation"))
        ) == revision,
        event=("approval", f"{message} from {approver}", approval),
    ):
        latest = store.get_incident(incident_id)
        pending = latest is not None and latest["status"] == "recommendation_pending"
        raise HTTPException(
            status_code=409,
            detail=RECOMMENDATION_CHANGED if pending else "Incident has no pending recommendation",
        )
    _audit("approve", {
        "incident_id": incident_id,
        "approver": approver,
        "actor_verified": verified,
        **_subject(http_request),
        "recommendation_revision": revision,
    })
    return approver


@app.post("/api/incidents/batch/approve", dependencies=APPROVE)
def batch_approve(request: BatchApprovalRequest, http_request: Request) -> dict[str, Any]:
    """Approve the listed incidents, and only those; `skipped` says why an entry was not approved."""
    approved: list[str] = []
    skipped: list[dict[str, str]] = []
    for entry in request.incidents:
        try:
            _approve_reviewed(entry.id, entry.recommendation_revision, request, http_request, "Batch approval")
        except HTTPException as exc:
            skipped.append({"id": entry.id, "reason": exc.detail})
        else:
            approved.append(entry.id)
    approver, _ = _actor(http_request, request.approver)
    _audit("batch_approve", {"approver": approver, "count": len(approved)})
    return {"approved": approved, "count": len(approved), "skipped": skipped}


@app.get("/api/incidents/{incident_id}", dependencies=INCIDENTS)
def get_incident(
    incident_id: str,
    events_limit: int = Query(DEFAULT_EVENT_LIMIT, ge=1, le=1000),
    events_before: int | None = Query(None, ge=1),
) -> dict[str, Any]:
    """The incident with its latest events (`events_limit`); `events_before` pages further back."""
    return _incident_with_events(incident_id, events_limit, events_before)


@app.get("/api/incidents/{incident_id}/postmortem", dependencies=INCIDENTS)
def postmortem(incident_id: str) -> Response:
    """Download a Markdown postmortem for a resolved or closed incident."""
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    if incident["status"] not in CLOSED_STATUSES:
        raise HTTPException(
            status_code=409,
            detail="Postmortem is available once the incident is resolved or closed",
        )
    markdown = render_postmortem(
        incident,
        store.events(incident_id, limit=1000),
        store.executions(incident_id),
    )
    safe_id = "".join(
        character if character.isalnum() or character in "._-" else "_"
        for character in incident_id
    )[:80] or "incident"
    return Response(
        content=markdown,
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="postmortem-{safe_id}.md"'},
    )


@app.post("/api/incidents/{incident_id}/investigate", response_model=InvestigateResponse, dependencies=INVESTIGATE)
def investigate(incident_id: str) -> InvestigateResponse:
    incident = store.get_incident(incident_id)
    if incident and incident["status"] in {"resolved", "closed"}:
        raise HTTPException(status_code=409, detail="Incident is already resolved")
    try:
        result = agent.investigate(incident_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    _audit("investigate", {"incident_id": incident_id})
    return InvestigateResponse(
        incident_id=incident_id, investigation=Investigation.model_validate(result)
    )


@app.post("/api/incidents/{incident_id}/approve", response_model=ApprovalResponse, dependencies=APPROVE)
def approve(
    incident_id: str, request: ApprovalRequest, http_request: Request
) -> ApprovalResponse:
    _approve_reviewed(
        incident_id, request.recommendation_revision, request, http_request, "Human approval recorded"
    )
    return ApprovalResponse(**_incident_with_events(incident_id))


# A remediation that is executing owns the incident until it finishes; every other
# unfinished status can be closed by an operator, who is accountable for the call.
MANUALLY_RESOLVABLE = frozenset(
    {"open", "investigating", "recommendation_pending", "approved"}
)


@app.post("/api/incidents/{incident_id}/resolve", dependencies=RESOLVE)
def resolve_incident(
    incident_id: str, request: ResolveRequest, http_request: Request
) -> dict[str, Any]:
    """Close an incident by hand, e.g. one stuck awaiting approval after its fault went away."""
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    previous = incident["status"]
    if previous in {"resolved", "closed"}:
        raise HTTPException(status_code=409, detail="Incident is already resolved")
    if previous not in MANUALLY_RESOLVABLE:
        raise HTTPException(
            status_code=409, detail="A remediation is executing; wait for it to finish"
        )
    resolved_at = utc_now()
    approver, verified = _actor(http_request, request.approver)
    resolution = {
        "approver": approver,
        "actor_verified": verified,
        **_subject(http_request),
        "note": request.note,
        "resolved_at": resolved_at,
        "previous_status": previous,
    }
    # Atomic: an execution that started since the read above is not overridden.
    if not store.merge_incident(
        incident_id,
        {"resolution": resolution},
        status="resolved",
        resolved_at=resolved_at,
        only_if_status=MANUALLY_RESOLVABLE,
    ):
        raise HTTPException(status_code=409, detail="Incident changed state; reload and retry")
    store.add_event(
        incident_id,
        "resolved",
        f"Resolved manually by {approver}: {request.note}",
        resolution,
    )
    _audit(
        "incident_resolve",
        {
            "incident_id": incident_id,
            "approver": approver,
            "note": request.note,
            "previous_status": previous,
        },
    )
    result = _incident_with_events(incident_id)
    notifier.notify(
        EVENT_RESOLVED,
        result,
        resolution="manual",
        approver=approver,
        note=request.note,
    )
    return result


@app.post("/api/incidents/{incident_id}/execute", response_model=ExecuteResponse, dependencies=EXECUTE)
def execute(
    incident_id: str, request: ExecuteRequest, http_request: Request
) -> ExecuteResponse:
    try:
        approver, _ = _actor(http_request, request.approver)
        result = remediation.execute(incident_id, approver, request.recommendation_revision)
    except RemediationError as exc:
        # 409 refused, 429 over the limit, 502 the service did not accept the action.
        headers = {"Retry-After": str(exc.retry_after)} if exc.retry_after else None
        raise HTTPException(status_code=exc.status_code, detail=str(exc), headers=headers) from exc
    return ExecuteResponse(**result)


# ─── Audit Log ────────────────────────────────────────────────────────────────

@app.get("/api/audit", dependencies=AUDIT)
def audit_log(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: str | None = Query(None, max_length=64),
    incident_id: str | None = Query(None, max_length=64),
    approver: str | None = Query(None, max_length=80),
) -> dict[str, Any]:
    """Audit entries, newest first; `total` counts every entry that matches the filters."""
    entries, total = store.audit_entries(
        limit=limit, offset=offset, action=action, incident_id=incident_id, approver=approver
    )
    return {"entries": entries, "total": total, "limit": limit, "offset": offset}


@app.get("/api/audit/export", dependencies=[Depends(_bind_audit_origin), *AUDIT])
def export_audit(
    export_format: str = Query("json", alias="format", pattern="^(json|csv)$"),
    since: date | None = None,
    until: date | None = None,
) -> StreamingResponse:
    """Download audit metadata for inclusive UTC dates, newest first."""
    if since and until and since > until:
        raise HTTPException(status_code=422, detail="since must not be later than until")
    start = since.isoformat() if since else None
    end = until.isoformat() if until else None
    try:
        before = _write_audit("audit_export", {"format": export_format, "since": start, "until": end})
    except DATABASE_ERRORS as exc:
        raise HTTPException(status_code=503, detail="Could not record audit export") from exc
    return StreamingResponse(
        _audit_download(store.iter_audit(before, start, end), export_format),
        media_type="text/csv" if export_format == "csv" else "application/json",
        headers={"Content-Disposition": f'attachment; filename="aegis-audit.{export_format}"', "Cache-Control": "no-store"},
    )


def _csv_cell(value: str) -> str:
    """Prefix text a spreadsheet would read as a formula with an apostrophe."""
    return "'" + value if re.match(r"^[\s\ufeff]*[=+@\-\t\r\n]", value) else value


def _audit_cell(value: str | int | None, csv_mode: bool) -> str | int | None:
    if not isinstance(value, str):
        return value
    value = redact_text(re.sub(rf"{TOKEN_PREFIX}[A-Za-z0-9_-]{{43}}", "[redacted:token]", value))
    return _csv_cell(value) if csv_mode else value


def _audit_download(rows: Iterator[dict[str, str | int | None]], fmt: str) -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.DictWriter(
        buffer, fieldnames=("id", "at", "action", "incident_id", "approver", "principal", "actor_verified")
    )
    if fmt == "csv":
        writer.writeheader()
    else:
        buffer.write('{"entries": [')
    count = 0
    for row in rows:
        entry = {key: _audit_cell(value, fmt == "csv") for key, value in row.items()}
        if fmt == "csv":
            writer.writerow(entry)
        else:
            buffer.write(("," if count else "") + json.dumps(entry))
        count += 1
        if buffer.tell() >= CSV_CHUNK_BYTES:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
    if fmt == "json":
        buffer.write(f'], "exported_at": {json.dumps(utc_now())}, "count": {count}}}')
    yield buffer.getvalue()


# ─── Identity ─────────────────────────────────────────────────────────────────


@app.get("/api/me", dependencies=[Depends(verify_api_key)])
def read_session(http_request: Request) -> dict[str, Any]:
    """
    Who the caller is and what their role may do.

    The control room uses this to hide actions the server would refuse, so a viewer
    never sees an Approve button that only earns a 403. The checks themselves stay on
    the server: this endpoint never widens what a token can do.
    """
    principal: Principal | None = getattr(http_request.state, "principal", None)
    if principal is None:
        # Demo mode: no key is configured, so every action is open.
        return {
            "name": None,
            "role": None,
            "source": "open",
            "permissions": sorted(permission.value for permission in Permission),
        }
    session: OidcSession | None = getattr(http_request.state, "oidc_session", None)
    return {
        "name": principal.name,
        "role": principal.role.value,
        "source": principal.source,
        "permissions": sorted(
            permission.value for permission in ROLE_PERMISSIONS[principal.role]
        ),
        # Only a cookie session needs it, and only to echo it back on writes.
        **({"csrf_token": session.csrf_token} if session else {}),
    }


# ─── Single sign-on ───────────────────────────────────────────────────────────

SSO_UNAVAILABLE = "Single sign-on is unavailable."
SSO_WORKERS = 8
SSO_DEADLINE_SECONDS = 15
_sso_pool = ThreadPoolExecutor(max_workers=SSO_WORKERS, thread_name_prefix="aegis-sso")
SIGN_IN_FAILED = "Sign-in failed."
ACCESS_DENIED_PAGE = (
    "<!doctype html><title>Access denied</title><h1>Access denied</h1>"
    "<p>Your identity provider signed you in, but your account is in no group that Aegis "
    "grants a role. Ask an administrator to add you to one.</p>"
)


def _set_cookie(response: Response, name: str, value: str, path: str, max_age: int) -> None:
    """Every SSO cookie is unreadable by scripts, https-only and not sent on cross-site POSTs."""
    response.set_cookie(
        name, value, max_age=max_age, path=path, httponly=True, secure=True, samesite="lax"
    )


def _clear_cookie(response: Response, name: str, path: str) -> None:
    response.delete_cookie(name, path=path, httponly=True, secure=True, samesite="lax")


def _sso() -> OidcClient:
    """The SSO client, or the 404 the route would have been without the feature."""
    if oidc_client is None:
        raise HTTPException(status_code=404, detail="Not Found")
    return oidc_client


def _audit_login_failure(request: Request, reason: str) -> None:
    """Audit a failed sign-in unless this address has already filled its budget of them."""
    client = _client_address(request)
    if _login_failure_audits.retry_after(client):
        return
    _login_failure_audits.record_failure(client)
    _audit("oidc_login_failed", {"reason": reason})


async def _run_sso(function: Callable[..., Response], *args: Any) -> Response:
    """
    Run IdP work on the SSO pool, not the threadpool every other route needs.

    Its calls to the IdP block, so a hung IdP can occupy at most SSO_WORKERS threads, and a
    caller waits at most SSO_DEADLINE_SECONDS for them. The caller's context travels along.
    """
    context = contextvars.copy_context()
    try:
        return await asyncio.wait_for(
            asyncio.get_running_loop().run_in_executor(_sso_pool, context.run, function, *args),
            SSO_DEADLINE_SECONDS,
        )
    except TimeoutError:
        logger.warning("oidc: the IdP did not answer within %s seconds", SSO_DEADLINE_SECONDS)
        raise HTTPException(status_code=502, detail=SSO_UNAVAILABLE) from None


@app.get("/auth/login", include_in_schema=False, dependencies=[Depends(_bind_audit_origin)])
async def oidc_login(request: Request) -> Response:
    """Send the browser to the IdP; the state is also pinned to this browser in a cookie."""
    return await _run_sso(_start_sign_in, request)


def _start_sign_in(request: Request) -> Response:
    client = _sso()
    try:
        url, state = client.begin(_client_address(request))
    except OidcError as exc:
        logger.warning("oidc login could not start: %s", exc)
        status = 503 if isinstance(exc, OidcBusyError) else 502
        raise HTTPException(status_code=status, detail=SSO_UNAVAILABLE) from None
    response = RedirectResponse(url, status_code=302)
    _set_cookie(response, TRANSACTION_COOKIE, state, "/", TRANSACTION_TTL_SECONDS)
    return response


@app.get("/auth/callback", include_in_schema=False, dependencies=[Depends(_bind_audit_origin)])
async def oidc_callback(
    request: Request, code: str = "", state: str = "", error: str = ""
) -> Response:
    """Finish a sign-in: validate the IdP's answer and open a session, or refuse."""
    return await _run_sso(_finish_sign_in, request, code, state, error)


def _finish_sign_in(request: Request, code: str, state: str, error: str) -> Response:
    client = _sso()
    try:
        if error or not code or not state:
            raise OidcError("the IdP did not return an authorization code")
        session = client.complete(code, state, request.cookies.get(TRANSACTION_COOKIE))
    except OidcAccessDeniedError as exc:
        logger.warning("oidc sign-in refused: %s (sub %s)", exc, exc.subject)
        _audit("oidc_login_failed", {"reason": str(exc), "sub": exc.subject})
        denied = HTMLResponse(ACCESS_DENIED_PAGE, status_code=403)
        _clear_cookie(denied, TRANSACTION_COOKIE, "/")
        return denied
    except OidcError as exc:
        logger.warning("oidc sign-in refused: %s", exc)
        _audit_login_failure(request, str(exc))
        raise HTTPException(status_code=401, detail=SIGN_IN_FAILED) from None
    _audit(
        "oidc_login",
        {
            "principal": session.principal.name,
            "sub": session.subject,
            "role": session.principal.role.value,
        },
    )
    response = RedirectResponse("/", status_code=303)
    _clear_cookie(response, TRANSACTION_COOKIE, "/")
    _set_cookie(response, SESSION_COOKIE, session.id, "/", client.session_ttl)
    return response


@app.post("/auth/logout", include_in_schema=False, dependencies=[Depends(_bind_audit_origin)])
def oidc_logout(request: Request) -> JSONResponse:
    """End the session behind the cookie; like any write made with a cookie, it needs the CSRF token."""
    client = _sso()
    session = _oidc_session(request)
    if session is None:
        raise HTTPException(status_code=401, detail="Not signed in.")
    _require_csrf_token(request, session)
    client.end(session.id)
    _audit("oidc_logout", {"principal": session.principal.name, "sub": session.subject})
    response = JSONResponse({"status": "signed_out"})
    _clear_cookie(response, SESSION_COOKIE, "/")
    return response


# ─── Principals ───────────────────────────────────────────────────────────────


def _principals_configured() -> None:
    """Named principals need the shared key as the bootstrap admin; minting tokens without it would be open."""
    if not API_KEY.strip():
        raise HTTPException(
            status_code=503, detail="Set AEGIS_API_KEY before managing principals."
        )


@app.get("/api/principals", dependencies=PRINCIPALS)
def list_principals() -> dict[str, Any]:
    """Named principals and their roles; token hashes are never returned."""
    _principals_configured()
    return {"principals": store.list_principals()}


@app.post("/api/principals", dependencies=PRINCIPALS)
def create_principal(request: PrincipalCreateRequest) -> dict[str, Any]:
    """Create a named principal and return its bearer token once."""
    _principals_configured()
    token = new_token()
    try:
        principal = store.create_principal(
            request.name, request.role.value, hash_token(token)
        )
    except INTEGRITY_ERRORS as exc:
        raise HTTPException(
            status_code=409, detail="A principal with that name already exists."
        ) from exc
    _audit(
        "principal_create",
        {
            "principal_id": principal["id"],
            "name": principal["name"],
            "role": principal["role"],
        },
    )
    return {"principal": principal, "token": token}


@app.post("/api/principals/{principal_id}/disable", dependencies=PRINCIPALS)
def disable_principal(principal_id: int) -> dict[str, Any]:
    """Stop a principal's token from authenticating until it is enabled again."""
    _principals_configured()
    principal = store.set_principal_disabled(principal_id, True)
    if principal is None:
        raise HTTPException(status_code=404, detail="Principal not found")
    _audit(
        "principal_disable",
        {"principal_id": principal_id, "name": principal["name"], "role": principal["role"]},
    )
    return {"principal": principal}


@app.post("/api/principals/{principal_id}/enable", dependencies=PRINCIPALS)
def enable_principal(principal_id: int) -> dict[str, Any]:
    """Allow a disabled principal's current token to authenticate again."""
    _principals_configured()
    principal = store.set_principal_disabled(principal_id, False)
    if principal is None:
        raise HTTPException(status_code=404, detail="Principal not found")
    _audit(
        "principal_enable",
        {"principal_id": principal_id, "name": principal["name"], "role": principal["role"]},
    )
    return {"principal": principal}


@app.post("/api/principals/{principal_id}/rotate", dependencies=PRINCIPALS)
def rotate_principal(principal_id: int) -> dict[str, Any]:
    """Issue a new token for a principal; the previous token stops working immediately."""
    _principals_configured()
    token = new_token()
    principal = store.rotate_principal_token(principal_id, hash_token(token))
    if principal is None:
        raise HTTPException(status_code=404, detail="Principal not found")
    _audit(
        "principal_rotate",
        {"principal_id": principal_id, "name": principal["name"], "role": principal["role"]},
    )
    return {"principal": principal, "token": token}


@app.post("/api/principals/{principal_id}/audit-identity/erase", dependencies=PRINCIPALS)
def erase_principal_audit_identity(principal_id: int) -> dict[str, Any]:
    """Remove a principal's client addresses from the audit log, keeping the entries.

    For a data-subject erasure request: the audit trail of what was approved stays intact,
    but the addresses the principal acted from are deleted.
    """
    _principals_configured()
    principal = next((p for p in store.list_principals() if p["id"] == principal_id), None)
    if principal is None:
        raise HTTPException(status_code=404, detail="Principal not found")
    erased = store.erase_audit_identity(principal["name"])
    _audit(
        "principal_audit_identity_erase",
        {"principal_id": principal_id, "name": principal["name"], "entries": erased},
    )
    return {"principal": principal, "erased": erased}


# ─── Chaos & Telemetry ────────────────────────────────────────────────────────

@app.post("/api/chaos", response_model=ChaosResponse, dependencies=CHAOS)
def chaos(request: ChaosRequest) -> ChaosResponse:
    if not API_KEY.strip():
        raise HTTPException(
            status_code=503,
            detail="Fault injection disabled: set AEGIS_API_KEY.",
        )
    if not SERVICE_KEY.strip():
        raise HTTPException(
            status_code=503,
            detail="Fault injection disabled: set AEGIS_SERVICE_KEY for the services' admin API.",
        )
    target = settings.catalog.remediation_targets.get(request.service)
    if target is None:
        raise HTTPException(status_code=404, detail=f"{request.service} is not in the service catalog")
    try:
        response = httpx.post(
            f"{target.rstrip('/')}/admin/faults",
            json=request.model_dump(exclude={"service"}),
            headers=bearer_header(SERVICE_KEY),
            timeout=5,
        )
        response.raise_for_status()
        _audit("chaos_inject", {"service": request.service, "fault": request.fault})
        return ChaosResponse(status="injected", service=request.service, result=response.json())
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Demo service unavailable: {error_summary(exc)}") from exc


@app.get("/api/catalog", dependencies=READ)
def catalog() -> dict[str, Any]:
    """What Aegis watches, so the control room can label and offer only what applies."""
    current = settings.catalog
    slo = current.slo
    return {
        "demo": not settings.catalog_path,
        "services": [{"name": s.name, "fixable": bool(s.admin_url)} for s in current.services],
        "slo": {"name": slo.name, "target": settings.slo_target, "window": settings.slo_window} if slo else None,
    }


@app.get("/api/license", dependencies=READ)
def read_license_status() -> dict[str, Any]:
    """The license or trial of this installation (never the key). Nothing is enforced from it."""
    return asdict(_license_status())


@app.get("/api/ai", dependencies=READ)
def read_ai_destination() -> dict[str, Any]:
    """Where AI requests go: the host name only, never the key or the full address."""
    return asdict(ai_destination(settings))


@app.get("/api/setup/status", dependencies=READ)
def setup_status() -> dict[str, Any]:
    """What the guided setup shows: backend reachability, scrape jobs, catalog, key and destinations."""
    destinations = notifier.status()["destinations"]
    return {
        "prometheus": prometheus_check(telemetry),
        "loki": loki_check(telemetry),
        "catalog": {"demo": not settings.catalog_path, "services": len(settings.catalog.services)},
        "api_key_set": bool(API_KEY),
        "notifications": [name for name, state in destinations.items() if state["configured"]],
    }


@app.post("/api/setup/catalog", dependencies=READ)
def setup_catalog(request: SetupCatalogRequest) -> dict[str, Any]:
    """A starter catalog for the chosen services, as text to save; the server writes nothing."""
    return {"catalog": build_catalog_toml(request.services), "services": len(request.services)}


@app.get("/api/metrics", dependencies=READ)
def metrics() -> list[MetricSnapshot]:
    return telemetry.metric_snapshot()


@app.get("/api/logs", dependencies=READ)
def logs(service: str | None = Query(None, max_length=64), limit: int = 40) -> list[dict[str, Any]]:
    return telemetry.recent_logs(service, max(1, min(limit, 200)))


@app.get("/api/runbooks", dependencies=READ)
def runbooks() -> list[Runbook]:
    directory = Path(settings.runbook_dir)
    return [Runbook(slug=path.stem, title=path.stem.replace("-", " ").title()) for path in sorted(directory.glob("*.md"))]


@app.post("/api/v1/alertmanager", dependencies=INGEST)
def alertmanager_webhook(body: AlertmanagerWebhook) -> dict[str, int]:
    """Receive an Alertmanager webhook: firing alerts open or refresh incidents, resolved ones close them."""
    counts = engine.ingest_alerts(body.alerts)
    _audit("alertmanager_ingest", dict(counts))
    return counts


@app.post("/api/engine/run-once", dependencies=ENGINE_RUN)
def run_engine_once() -> dict[str, Any]:
    fired = engine.run_once()
    _audit("engine_run_once", {"fired": len(fired)})
    return {"fired": fired}


# ─── Helpers ──────────────────────────────────────────────────────────────────

CSV_COLUMNS = ["id", "title", "severity", "status", "root_cause_key", "first_seen", "last_seen", "resolved_at"]


def _incidents_csv() -> Iterator[str]:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_COLUMNS)
    writer.writeheader()
    for incident in store.iter_incidents():
        writer.writerow({column: _csv_cell(incident.get(column) or "") for column in CSV_COLUMNS})
        if buffer.tell() > CSV_CHUNK_BYTES:
            yield buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
    yield buffer.getvalue()


def _incidents_json() -> Iterator[str]:
    count = 0
    yield '{"incidents": ['
    for incident in store.iter_incidents():
        yield ("," if count else "") + json.dumps(incident)
        count += 1
    yield f'], "exported_at": {json.dumps(utc_now())}, "count": {count}}}'


def _reviewable(incident: dict[str, Any]) -> dict[str, Any]:
    """The incident with its recommendation as it would run now, and the revision to approve."""
    recommendation = remediation.reviewable(incident["data"].get("recommendation"))
    data = incident["data"]
    if recommendation:
        data = {**data, "recommendation": recommendation}
    return {**incident, "data": data, "recommendation_revision": recommendation_revision(recommendation)}


def _summaries(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Incident summaries, with what to review on those that wait for an approval."""
    return [_reviewable(row) if "recommendation" in row["data"] else row for row in rows]


def _incident_with_events(
    incident_id: str, events_limit: int = DEFAULT_EVENT_LIMIT, events_before: int | None = None
) -> dict[str, Any]:
    incident = store.get_incident(incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident = _reviewable(incident)
    return {
        **incident,
        "approved_revision": approved_revision(incident["data"].get("approval")),
        "events": store.events(incident_id, events_limit, events_before),
        "events_total": store.count_events(incident_id),
        "similar_incidents": store.similar_incidents(
            incident["root_cause_key"], incident_id, 5
        ),
    }


LIVENESS_DETAIL = {
    "ok": (True, "answering metric scrapes"),
    "breaching": (False, "not answering metric scrapes"),
    "unavailable": (None, "unknown: Prometheus cannot be read"),
}


def _catalog_service_statuses() -> list[ServiceStatus]:
    """Each catalog service's health: its admin API if it has one, else its liveness signal."""
    signals = engine.status().signals
    statuses = []
    for service in settings.catalog.services:
        if service.admin_url:
            statuses.append(_service_status(service.name, service.admin_url))
        elif service.liveness:
            available, detail = LIVENESS_DETAIL.get(
                signals.get(service.liveness, ""), (None, "no scrape data yet")
            )
            statuses.append(ServiceStatus(name=service.name, available=available, detail=detail))
        else:
            statuses.append(
                ServiceStatus(name=service.name, available=None, detail="watched through the services that call it")
            )
    return statuses


def _service_status(name: str, url: str) -> ServiceStatus:
    try:
        response = httpx.get(f"{url.rstrip('/')}/healthz", timeout=1)
        return ServiceStatus(name=name, available=response.is_success, status_code=response.status_code)
    except httpx.HTTPError as exc:
        logger.warning("Health check of %s failed: %s", name, exc)
        return ServiceStatus(name=name, available=False, error=error_summary(exc))


def _prometheus_status() -> TelemetryStatus:
    result = telemetry.prometheus_query("up")
    return TelemetryStatus(available=result.get("value") is not None, error=result.get("error"))
