"""Application settings with validation and environment variable support."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, tzinfo
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from aegis.catalog import KUBERNETES_NAME, Catalog, CatalogError, demo_catalog, load_catalog
from aegis.kube_diagnostics import DiagnosticsScope
from aegis.kubernetes import KubernetesScope
from aegis.models import KUBERNETES_ACTIONS, RemediationAction
from aegis.rbac import Role

MAX_PORT = 65535
# The engine's stop() waits grace + 5 s; with uvicorn's 10 s drain that must fit Compose's 30 s.
MAX_SHUTDOWN_GRACE_SECONDS = 15
MAX_REMEDIATION_ATTEMPTS = 10
MAX_WEBHOOK_ATTEMPTS = 5
MAX_PAGERDUTY_ROUTING_KEY_CHARS = 255
POSTGRES_URL_SCHEMES = ("postgresql://", "postgres://")
MAX_CHANNEL_KEY_CHARS = 255
SMTP_SECURITY_MODES = ("starttls", "ssl", "none")
MIN_WEBHOOK_SECRET_CHARS = 16
REMEDIATION_TARGETS = frozenset({"checkout", "inventory"})
# Kubernetes actions are left out on purpose: they have to be listed explicitly.
AI_PROVIDERS = ("auto", "openai", "ollama", "none")
ADMIN_ACTIONS = tuple(action for action in RemediationAction if action.value not in KUBERNETES_ACTIONS)
DEFAULT_REMEDIATION_ALLOWED = ",".join(
    f"{target}:{action.value}" for target in sorted(REMEDIATION_TARGETS) for action in ADMIN_ACTIONS
)
_KUBERNETES_NAME_PATTERN = re.compile(KUBERNETES_NAME)
# Host headers always accepted: local access, and the Compose service names that Prometheus,
# the health checks and the services themselves use to reach each other.
DEFAULT_ALLOWED_HOSTS = ("localhost", "127.0.0.1", "control", "checkout", "inventory")
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
# Where the OpenAI library sends requests when nothing else is configured.
PUBLIC_OPENAI_URL = "https://api.openai.com/v1"
_PRINTABLE_ASCII = re.compile(r"[!-~]+")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_SMTP_HOST_PATTERN = re.compile(r"[A-Za-z0-9._:-]+")
_EMAIL_PATTERN = re.compile(r"[^@\s<>,;\"]+@[^@\s<>,;\"]+")
# Loki tenant IDs; | joins several tenants for a federated query.
_TENANT_PATTERN = re.compile(r"[A-Za-z0-9!_.*'()|-]{1,150}")
_REGION_PATTERN = re.compile(r"[a-z]{2}(-[a-z]+)+-\d")
_HOST_PATTERN = re.compile(r"(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")
_DURATION_PATTERN = re.compile(r"^[1-9]\d*[smhd]$")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_TIME_PATTERN = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})


def oidc_url_problem(value: str) -> str | None:
    """Why this is not an https URL (http is allowed on loopback, for local development)."""
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return "must be a valid https URL"
    if not parts.hostname or parts.fragment:
        return "must be an https URL without a fragment"
    if parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS):
        return None
    return "must use https (http is only accepted for localhost)"


def ai_address_problem(value: str) -> str | None:
    """Why this cannot be the address of an AI gateway; never repeats the value, which may hold a password."""
    if not _PRINTABLE_ASCII.fullmatch(value):
        return "must be a URL without spaces, control characters or non-ASCII characters"
    if problem := oidc_url_problem(value):
        return problem
    parts = urlsplit(value)
    if "@" in parts.netloc:
        return "must not contain a user name or password (the key belongs in OPENAI_API_KEY)"
    if "?" in value or "#" in value:
        return "must not contain a query or fragment"
    if not _SMTP_HOST_PATTERN.fullmatch(parts.hostname or ""):
        return "must have a plain host name such as ai-gateway.example.com"
    return None


def email_recipients(value: str) -> tuple[str, ...]:
    """A comma-separated address list, trimmed, with empty entries dropped."""
    return tuple(item.strip() for item in value.split(",") if item.strip())


def _duration_seconds(value: str) -> int:
    """Seconds in a validated Prometheus duration such as 30m or 2h."""
    return int(value[:-1]) * _DURATION_UNITS[value[-1]]


def _time_minutes(value: str) -> int:
    """Minutes after midnight for a validated HH:MM time."""
    hours, minutes = value.split(":")
    return int(hours) * 60 + int(minutes)


def parse_pause_windows(value: str) -> tuple[tuple[int, int], ...]:
    """Minutes after midnight for each validated ``HH:MM-HH:MM`` window in ``value``."""
    windows = []
    for entry in value.split(","):
        entry = entry.strip()
        if not entry:
            continue
        start, _, end = entry.partition("-")
        windows.append((_time_minutes(start), _time_minutes(end)))
    return tuple(windows)


def resolve_timezone(name: str) -> tzinfo:
    """The timezone quiet windows are evaluated in; UTC never needs a tz database."""
    cleaned = name.strip()
    if cleaned.upper() in {"", "UTC", "ETC/UTC", "Z"}:
        return UTC
    return ZoneInfo(cleaned)


def pause_window_problems(value: str, env_name: str) -> list[str]:
    """Describe malformed daily HH:MM-HH:MM windows for one destination."""
    if not isinstance(value, str):
        return [f"{env_name} must be text, got {value!r}"]
    if not value.strip():
        return []
    problems = []
    for entry in value.split(","):
        entry = entry.strip()
        start, separator, end = entry.partition("-")
        if (
            not entry
            or not separator
            or not _TIME_PATTERN.fullmatch(start)
            or not _TIME_PATTERN.fullmatch(end)
        ):
            problems.append(
                f"{env_name} entries must look like HH:MM-HH:MM, got {entry!r}"
            )
        elif start == end:
            problems.append(
                f"{env_name} entry {entry!r} must have different start and end times"
            )
    return problems


class SettingsError(ValueError):
    """Raised at startup when the environment holds an unusable configuration."""


def _env(name: str, default: str) -> Any:
    """Read an environment variable when a Settings instance is built, not at import time."""
    return field(default_factory=lambda: os.getenv(name, default), metadata={"env": name})


def _secret_env(name: str) -> Any:
    """A credential: read like _env (empty by default) but kept out of repr()."""
    return field(default_factory=lambda: os.getenv(name, ""), metadata={"env": name}, repr=False)


def _env_int(name: str, default: int) -> Any:
    """
    Read an integer environment variable.

    A value that is not an integer is kept as the raw string so that validation
    can report it by name; silently using the default would hide a typo such as
    AEGIS_RATE_LIMIT_MAX=1O0 behind a weaker limit than the operator intended.
    """

    def parse() -> int | str:
        raw = os.getenv(name)
        if raw is None or not raw.strip():
            return default
        try:
            return int(raw)
        except ValueError:
            return raw

    return field(default_factory=parse, metadata={"env": name})


def _env_float(name: str, default: float) -> Any:
    """Read a float environment variable; an unrecognised value is kept so validation names it."""

    def parse() -> float | str:
        raw = os.getenv(name)
        if raw is None or not raw.strip():
            return default
        try:
            return float(raw)
        except ValueError:
            return raw

    return field(default_factory=parse, metadata={"env": name})


def _env_bool(name: str, default: bool) -> Any:
    """Read a boolean environment variable; an unrecognised value is kept so validation names it."""

    def parse() -> bool | str:
        raw = os.getenv(name)
        if raw is None or not raw.strip():
            return default
        lowered = raw.strip().lower()
        if lowered in _TRUE:
            return True
        if lowered in _FALSE:
            return False
        return raw

    return field(default_factory=parse, metadata={"env": name})


def _origin_problem(origin: str) -> str | None:
    """Describe why a CORS origin is unusable, or return None when it is a bare origin."""
    if origin == "*":
        return "wildcard origins are not allowed; list each origin explicitly"
    try:
        parts = urlsplit(origin)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return "is not a valid URL"
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return "must look like https://host[:port]"
    if parts.path or parts.query or parts.fragment or parts.username:
        return "must not include a path, query, fragment, or credentials"
    return None


@dataclass(frozen=True)
class Settings:
    """
    Application settings loaded from environment variables.

    Values are resolved when a Settings instance is created, so tests and callers
    that adjust the environment first see the change. Construction validates every
    value and raises SettingsError listing all problems, so a bad deployment fails
    at startup instead of misbehaving later.
    """

    # Prometheus, and its credentials: a bearer token, or a username and password.
    prometheus_url: str = _env("PROMETHEUS_URL", "http://localhost:9090")
    prometheus_bearer_token: str = _secret_env("PROMETHEUS_BEARER_TOKEN")
    prometheus_username: str = _env("PROMETHEUS_USERNAME", "")
    prometheus_password: str = _secret_env("PROMETHEUS_PASSWORD")

    # Loki, its credentials, and the tenant sent as X-Scope-OrgID to a multi-tenant Loki.
    loki_url: str = _env("LOKI_URL", "http://localhost:3100")
    loki_bearer_token: str = _secret_env("LOKI_BEARER_TOKEN")
    loki_username: str = _env("LOKI_USERNAME", "")
    loki_password: str = _secret_env("LOKI_PASSWORD")
    loki_tenant_id: str = _env("LOKI_TENANT_ID", "")

    # Service URLs (the bundled demo's admin APIs)
    checkout_url: str = _env("CHECKOUT_URL", "http://localhost:8080")
    inventory_url: str = _env("INVENTORY_URL", "http://localhost:8081")
    # The services Aegis watches; empty means the bundled checkout/inventory demo.
    catalog_path: str = _env("AEGIS_CATALOG_PATH", "")

    # Listener
    port: int = _env_int("PORT", 8000)

    # Storage
    db_path: str = _env("AEGIS_DB_PATH", "./data/aegis.db")
    # A PostgreSQL URL (postgresql://user:password@host/db) replaces the SQLite file at db_path.
    database_url: str = _secret_env("AEGIS_DATABASE_URL")
    log_dir: str = _env("AEGIS_LOG_DIR", "./logs")
    runbook_dir: str = _env("AEGIS_RUNBOOK_DIR", "./runbooks")

    # Engine
    poll_seconds: int = _env_int("AEGIS_POLL_SECONDS", 5)
    max_evidence_history: int = _env_int("AEGIS_MAX_EVIDENCE", 100)
    resolution_cycles: int = _env_int("AEGIS_RESOLUTION_CYCLES", 2)
    signal_event_interval: int = _env_int("AEGIS_SIGNAL_EVENT_INTERVAL", 60)
    # Resolved incidents (with their events and executions) older than this many days are pruned; 0 keeps all.
    retention_days: int = _env_int("AEGIS_RETENTION_DAYS", 30)
    # Audit entries older than this many days are pruned (a separate clock: the audit log is
    # the record of who approved what, so by default it is kept); 0 keeps all.
    audit_retention_days: int = _env_int("AEGIS_AUDIT_RETENTION_DAYS", 0)
    # Supervision: a cycle longer than the timeout is abandoned and counted as a failure;
    # no success for stale_intervals polls (plus one cycle timeout) marks the engine stalled.
    cycle_timeout_seconds: int = _env_int("AEGIS_CYCLE_TIMEOUT_SECONDS", 60)
    engine_stale_intervals: int = _env_int("AEGIS_ENGINE_STALE_INTERVALS", 3)
    engine_max_backoff_seconds: int = _env_int("AEGIS_ENGINE_MAX_BACKOFF_SECONDS", 60)
    shutdown_grace_seconds: int = _env_int("AEGIS_SHUTDOWN_GRACE_SECONDS", 10)
    # Replicas on one PostgreSQL database: how long the engine leader's claim lasts without renewal.
    leader_lease_seconds: int = _env_int("AEGIS_LEADER_LEASE_SECONDS", 30)

    # The license key for production use, checked offline (aegis/license.py); empty is the trial.
    license_key: str = _secret_env("AEGIS_LICENSE_KEY")

    # LLM
    openai_model: str = _env("OPENAI_MODEL", "gpt-4.1-mini")
    # An OpenAI-format gateway to use instead of the public service; empty is the public service.
    # This is the variable the OpenAI library also reads by itself, so there is only one address
    # and it is always the validated one. Kept out of repr(): a refused value may hold a password.
    openai_base_url: str = _secret_env("OPENAI_BASE_URL")
    # Certificate authorities (PEM) trusted for these requests, instead of the public ones. The file
    # is read by the control plane only: the backup job shares these settings without the file.
    openai_ca_file: str = _env("AEGIS_OPENAI_CA_FILE", "")
    # Which model answers the tool-calling investigation (aegis/ai_providers.py): "auto" uses
    # OpenAI only while OPENAI_API_KEY is set; "ollama" a local server and never anything
    # implicitly; "none" always the deterministic investigator.
    ai_provider: str = _env("AEGIS_AI_PROVIDER", "auto")
    ollama_url: str = _env("AEGIS_OLLAMA_URL", "http://localhost:11434")
    ollama_model: str = _env("AEGIS_OLLAMA_MODEL", "llama3.1")

    # Security
    api_key: str = _secret_env("AEGIS_API_KEY")
    # Lets control_main serve an open API (no AEGIS_API_KEY) on a non-loopback host.
    allow_unauthenticated: bool = _env_bool("AEGIS_ALLOW_UNAUTHENTICATED", False)
    # Sent to services' admin APIs (remediation, fault injection). Never AEGIS_API_KEY:
    # a service that held the admin key could act as an admin on the control plane.
    service_key: str = _secret_env("AEGIS_SERVICE_KEY")
    # When set, /metrics requires this bearer token (and nothing else); empty keeps it open.
    metrics_token: str = _secret_env("AEGIS_METRICS_TOKEN")
    rate_limit_window: int = _env_int("AEGIS_RATE_LIMIT_WINDOW", 60)
    rate_limit_max: int = _env_int("AEGIS_RATE_LIMIT_MAX", 600)
    rate_limit_mutation_max: int = _env_int("AEGIS_RATE_LIMIT_MUTATION_MAX", 30)
    auth_fail_window: int = _env_int("AEGIS_AUTH_FAIL_WINDOW", 60)
    auth_fail_max: int = _env_int("AEGIS_AUTH_FAIL_MAX", 10)
    max_body_bytes: int = _env_int("AEGIS_MAX_BODY_BYTES", 65536)
    cors_origins_raw: str = _env("AEGIS_CORS_ORIGINS", "")
    allowed_hosts_raw: str = _env("AEGIS_ALLOWED_HOSTS", "")
    # Reverse proxies (addresses or CIDR networks, or *) whose X-Forwarded-For is believed,
    # so lockout, rate limits and audit see the real client. Empty keeps uvicorn's
    # loopback-only default.
    forwarded_allow_ips: str = _env("AEGIS_FORWARDED_ALLOW_IPS", "")

    # Single sign-on for the control room (OIDC authorization code flow with PKCE). Off until
    # AEGIS_OIDC_ISSUER is set; API tokens keep working either way.
    oidc_issuer: str = _env("AEGIS_OIDC_ISSUER", "")
    oidc_client_id: str = _env("AEGIS_OIDC_CLIENT_ID", "")
    oidc_client_secret: str = _secret_env("AEGIS_OIDC_CLIENT_SECRET")
    # The absolute URL of /auth/callback as the browser reaches it, registered with the IdP.
    oidc_redirect_uri: str = _env("AEGIS_OIDC_REDIRECT_URI", "")
    oidc_scopes: str = _env("AEGIS_OIDC_SCOPES", "openid profile email")
    oidc_groups_claim: str = _env("AEGIS_OIDC_GROUPS_CLAIM", "groups")
    # The claim shown as the user's name in audit entries; it must be unique and set by the IdP.
    oidc_name_claim: str = _env("AEGIS_OIDC_NAME_CLAIM", "preferred_username")
    # "group=role,group=role": anyone in no mapped group is refused a session, unless a default
    # role is set (empty: deny).
    oidc_role_mapping_raw: str = _env("AEGIS_OIDC_ROLE_MAPPING", "")
    oidc_default_role_raw: str = _env("AEGIS_OIDC_DEFAULT_ROLE", "")
    oidc_session_ttl_seconds: int = _env_int("AEGIS_OIDC_SESSION_TTL_SECONDS", 28800)
    # The token endpoint (which receives the client secret) and the JWKS URI must sit on the
    # issuer's host or a subdomain of it, unless this is set (Google uses other hosts).
    oidc_allow_cross_host_endpoints: bool = _env_bool("AEGIS_OIDC_ALLOW_CROSS_HOST_ENDPOINTS", False)

    # Detection
    detection_cycles: int = _env_int("AEGIS_DETECTION_CYCLES", 2)
    blind_seconds: int = _env_int("AEGIS_BLIND_SECONDS", 300)
    reopen_cooldown_seconds: int = _env_int("AEGIS_REOPEN_COOLDOWN_SECONDS", 300)
    # Checkout availability SLO and its fast-burn alert.
    slo_target: float = _env_float("AEGIS_SLO_TARGET", 0.995)
    slo_window: str = _env("AEGIS_SLO_WINDOW", "30m")
    slo_burn_threshold: float = _env_float("AEGIS_SLO_BURN_THRESHOLD", 6.0)
    slo_burn_window: str = _env("AEGIS_SLO_BURN_WINDOW", "2m")
    # Remediation safety
    remediation_dry_run: bool = _env_bool("AEGIS_REMEDIATION_DRY_RUN", False)
    remediation_max_attempts: int = _env_int("AEGIS_REMEDIATION_MAX_ATTEMPTS", 3)
    remediation_backoff_ms: int = _env_int("AEGIS_REMEDIATION_BACKOFF_MS", 500)
    remediation_timeout_seconds: int = _env_int("AEGIS_REMEDIATION_TIMEOUT_SECONDS", 5)
    remediation_max_per_window: int = _env_int("AEGIS_REMEDIATION_MAX_PER_WINDOW", 5)
    remediation_window_seconds: int = _env_int("AEGIS_REMEDIATION_WINDOW_SECONDS", 300)
    remediation_verify_seconds: int = _env_int("AEGIS_REMEDIATION_VERIFY_SECONDS", 180)
    remediation_verify_interval: int = _env_int("AEGIS_REMEDIATION_VERIFY_INTERVAL", 5)
    remediation_allowed_actions_raw: str = _env(
        "AEGIS_REMEDIATION_ALLOWED_ACTIONS", DEFAULT_REMEDIATION_ALLOWED
    )
    # Kubernetes remediation: restart, scale or roll back a catalog service's Deployment.
    # Off by default; see docs/remediation.md.
    kubernetes_enabled: bool = _env_bool("AEGIS_KUBERNETES_ENABLED", False)
    kubernetes_api_url: str = _env("AEGIS_KUBERNETES_API_URL", "https://kubernetes.default.svc")
    kubernetes_token_file: str = _env(
        "AEGIS_KUBERNETES_TOKEN_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/token"
    )
    kubernetes_ca_file: str = _env(
        "AEGIS_KUBERNETES_CA_FILE", "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
    )
    # The only namespaces Aegis may act in; a Deployment elsewhere is refused.
    kubernetes_namespaces_raw: str = _env("AEGIS_KUBERNETES_NAMESPACES", "")
    kubernetes_min_replicas: int = _env_int("AEGIS_KUBERNETES_MIN_REPLICAS", 1)
    kubernetes_max_replicas: int = _env_int("AEGIS_KUBERNETES_MAX_REPLICAS", 3)
    # Read-only pod diagnostics in investigations, switched and scoped apart from remediation;
    # see docs/kubernetes-diagnostics.md. Uses the API URL, token and CA above.
    kubernetes_diagnostics_enabled: bool = _env_bool("AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED", False)
    kubernetes_diagnostics_namespaces_raw: str = _env("AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES", "")

    # Optional telemetry sources for catalog signals with source = "datadog" or "cloudwatch".
    datadog_api_key: str = _secret_env("AEGIS_DATADOG_API_KEY")
    datadog_app_key: str = _secret_env("AEGIS_DATADOG_APP_KEY")
    datadog_url: str = _env("AEGIS_DATADOG_URL", "https://api.datadoghq.com")
    cloudwatch_region: str = _env("AEGIS_CLOUDWATCH_REGION", "")
    cloudwatch_access_key_id: str = _secret_env("AEGIS_CLOUDWATCH_ACCESS_KEY_ID")
    cloudwatch_secret_access_key: str = _secret_env("AEGIS_CLOUDWATCH_SECRET_ACCESS_KEY")
    cloudwatch_session_token: str = _secret_env("AEGIS_CLOUDWATCH_SESSION_TOKEN")
    # Blank means https://monitoring.<region>.amazonaws.com/; set it for a VPC or FIPS endpoint.
    cloudwatch_url: str = _env("AEGIS_CLOUDWATCH_URL", "")

    # Outbound notifications
    webhook_url: str = _env("AEGIS_WEBHOOK_URL", "")
    webhook_secret: str = _secret_env("AEGIS_WEBHOOK_SECRET")
    webhook_timeout_seconds: int = _env_int("AEGIS_WEBHOOK_TIMEOUT_SECONDS", 3)
    webhook_max_attempts: int = _env_int("AEGIS_WEBHOOK_MAX_ATTEMPTS", 3)
    webhook_backoff_ms: int = _env_int("AEGIS_WEBHOOK_BACKOFF_MS", 250)
    # Chat adapters use the same incident events but their own endpoint credentials.
    slack_webhook_url: str = _secret_env("AEGIS_SLACK_WEBHOOK_URL")
    pagerduty_routing_key: str = _secret_env("AEGIS_PAGERDUTY_ROUTING_KEY")
    pagerduty_events_url: str = _env(
        "AEGIS_PAGERDUTY_EVENTS_URL", "https://events.pagerduty.com/v2/enqueue"
    )
    opsgenie_api_key: str = _secret_env("AEGIS_OPSGENIE_API_KEY")
    # Use https://api.eu.opsgenie.com for an EU account.
    opsgenie_url: str = _env("AEGIS_OPSGENIE_URL", "https://api.opsgenie.com")
    # A Microsoft Teams Workflows webhook; Office 365 connector URLs are retired.
    teams_webhook_url: str = _secret_env("AEGIS_TEAMS_WEBHOOK_URL")
    # Email goes through one SMTP relay; it is off while AEGIS_SMTP_HOST is empty.
    smtp_host: str = _env("AEGIS_SMTP_HOST", "")
    smtp_port: int = _env_int("AEGIS_SMTP_PORT", 587)
    smtp_username: str = _secret_env("AEGIS_SMTP_USERNAME")
    smtp_password: str = _secret_env("AEGIS_SMTP_PASSWORD")
    smtp_security: str = _env("AEGIS_SMTP_SECURITY", "starttls")
    email_from: str = _env("AEGIS_EMAIL_FROM", "")
    email_to: str = _env("AEGIS_EMAIL_TO", "")
    # Per-destination daily windows during which new notifications are suppressed.
    webhook_pause_windows: str = _env("AEGIS_WEBHOOK_PAUSE_WINDOWS", "")
    slack_pause_windows: str = _env("AEGIS_SLACK_PAUSE_WINDOWS", "")
    pagerduty_pause_windows: str = _env("AEGIS_PAGERDUTY_PAUSE_WINDOWS", "")
    opsgenie_pause_windows: str = _env("AEGIS_OPSGENIE_PAUSE_WINDOWS", "")
    teams_pause_windows: str = _env("AEGIS_TEAMS_PAUSE_WINDOWS", "")
    email_pause_windows: str = _env("AEGIS_EMAIL_PAUSE_WINDOWS", "")
    # Windows are wall-clock times in this zone; the process itself still runs in UTC.
    notification_timezone: str = _env("AEGIS_NOTIFICATION_TIMEZONE", "UTC")

    def __post_init__(self) -> None:
        problems: list[str] = []
        for name in ("prometheus_url", "loki_url", "checkout_url", "inventory_url"):
            problem = self._url_problem(getattr(self, name))
            if problem:
                problems.append(f"{name.upper()} {problem}")
        if self.ai_provider not in AI_PROVIDERS:
            problems.append(f"AEGIS_AI_PROVIDER must be one of {', '.join(AI_PROVIDERS)}, got {self.ai_provider!r}")
        elif self.ai_provider == "ollama":
            if problem := self._url_problem(self.ollama_url):
                problems.append(f"AEGIS_OLLAMA_URL {problem}")
            if not self.ollama_model.strip():
                problems.append("AEGIS_OLLAMA_MODEL must name a model when AEGIS_AI_PROVIDER=ollama")
        elif self.ai_provider != "none" and (problem := ai_address_problem(self.openai_address)):
            problems.append(f"OPENAI_BASE_URL {problem}")
        if self.database_url and not self.database_url.startswith(POSTGRES_URL_SCHEMES):
            problems.append("AEGIS_DATABASE_URL must be a postgresql:// or postgres:// URL")
        if self.webhook_url:
            problem = self._url_problem(self.webhook_url, show_value=False)
            if problem:
                problems.append(f"AEGIS_WEBHOOK_URL {problem}")
            if len(self.webhook_secret) < MIN_WEBHOOK_SECRET_CHARS:
                problems.append(
                    f"AEGIS_WEBHOOK_SECRET must be at least {MIN_WEBHOOK_SECRET_CHARS} "
                    "characters when AEGIS_WEBHOOK_URL is set"
                )
        if self.slack_webhook_url:
            problem = self._url_problem(self.slack_webhook_url, show_value=False)
            if problem:
                problems.append(f"AEGIS_SLACK_WEBHOOK_URL {problem}")
        if self.pagerduty_routing_key:
            problem = self._url_problem(self.pagerduty_events_url, show_value=False)
            if problem:
                problems.append(f"AEGIS_PAGERDUTY_EVENTS_URL {problem}")
            if len(self.pagerduty_routing_key) > MAX_PAGERDUTY_ROUTING_KEY_CHARS:
                problems.append(
                    f"AEGIS_PAGERDUTY_ROUTING_KEY must be at most "
                    f"{MAX_PAGERDUTY_ROUTING_KEY_CHARS} characters"
                )
        if self.service_key.strip() and self.service_key.strip() == self.api_key.strip():
            problems.append(
                "AEGIS_SERVICE_KEY must differ from AEGIS_API_KEY: services must not hold "
                "the control plane's admin key"
            )
        problems.extend(self._backend_credential_problems())
        problems.extend(self._source_problems())
        problems.extend(self._channel_problems())
        problems.extend(self._oidc_problems())
        problems.extend(self._pause_window_problems())
        problems.extend(self._forwarded_allow_ips_problems())
        problems.extend(self._notification_timezone_problems())
        if not isinstance(self.slo_target, (int, float)) or isinstance(self.slo_target, bool):
            problems.append(
                f"AEGIS_SLO_TARGET must be a number between 0 and 1, got {self.slo_target!r}"
            )
        elif not 0 < self.slo_target < 1:
            problems.append(
                f"AEGIS_SLO_TARGET must be between 0 and 1 (exclusive), got {self.slo_target}"
            )
        if not isinstance(self.slo_burn_threshold, (int, float)) or isinstance(
            self.slo_burn_threshold, bool
        ):
            problems.append(
                f"AEGIS_SLO_BURN_THRESHOLD must be a positive number, got {self.slo_burn_threshold!r}"
            )
        elif self.slo_burn_threshold <= 0:
            problems.append(
                f"AEGIS_SLO_BURN_THRESHOLD must be greater than 0, got {self.slo_burn_threshold}"
            )
        windows_valid = True
        for env_name, value in (
            ("AEGIS_SLO_WINDOW", self.slo_window),
            ("AEGIS_SLO_BURN_WINDOW", self.slo_burn_window),
        ):
            if not isinstance(value, str) or not _DURATION_PATTERN.fullmatch(value):
                problems.append(
                    f"{env_name} must be a Prometheus duration such as 30m or 1h, got {value!r}"
                )
                windows_valid = False
        if windows_valid and _duration_seconds(self.slo_burn_window) > _duration_seconds(
            self.slo_window
        ):
            problems.append("AEGIS_SLO_BURN_WINDOW must not be longer than AEGIS_SLO_WINDOW")
        minimums = {
            "PORT": ("port", 1),
            "AEGIS_POLL_SECONDS": ("poll_seconds", 1),
            "AEGIS_MAX_EVIDENCE": ("max_evidence_history", 1),
            "AEGIS_RESOLUTION_CYCLES": ("resolution_cycles", 1),
            "AEGIS_SIGNAL_EVENT_INTERVAL": ("signal_event_interval", 0),
            "AEGIS_RETENTION_DAYS": ("retention_days", 0),
            "AEGIS_AUDIT_RETENTION_DAYS": ("audit_retention_days", 0),
            "AEGIS_CYCLE_TIMEOUT_SECONDS": ("cycle_timeout_seconds", 1),
            "AEGIS_ENGINE_STALE_INTERVALS": ("engine_stale_intervals", 1),
            "AEGIS_ENGINE_MAX_BACKOFF_SECONDS": ("engine_max_backoff_seconds", 1),
            "AEGIS_SHUTDOWN_GRACE_SECONDS": ("shutdown_grace_seconds", 0),
            "AEGIS_LEADER_LEASE_SECONDS": ("leader_lease_seconds", 3),
            "AEGIS_RATE_LIMIT_WINDOW": ("rate_limit_window", 1),
            "AEGIS_RATE_LIMIT_MAX": ("rate_limit_max", 1),
            "AEGIS_RATE_LIMIT_MUTATION_MAX": ("rate_limit_mutation_max", 1),
            "AEGIS_AUTH_FAIL_WINDOW": ("auth_fail_window", 1),
            "AEGIS_AUTH_FAIL_MAX": ("auth_fail_max", 1),
            "AEGIS_MAX_BODY_BYTES": ("max_body_bytes", 1),
            "AEGIS_DETECTION_CYCLES": ("detection_cycles", 1),
            "AEGIS_BLIND_SECONDS": ("blind_seconds", 0),
            "AEGIS_REOPEN_COOLDOWN_SECONDS": ("reopen_cooldown_seconds", 0),
            "AEGIS_REMEDIATION_MAX_ATTEMPTS": ("remediation_max_attempts", 1),
            "AEGIS_REMEDIATION_BACKOFF_MS": ("remediation_backoff_ms", 0),
            "AEGIS_REMEDIATION_TIMEOUT_SECONDS": ("remediation_timeout_seconds", 1),
            "AEGIS_REMEDIATION_MAX_PER_WINDOW": ("remediation_max_per_window", 1),
            "AEGIS_REMEDIATION_WINDOW_SECONDS": ("remediation_window_seconds", 1),
            "AEGIS_REMEDIATION_VERIFY_SECONDS": ("remediation_verify_seconds", 0),
            "AEGIS_REMEDIATION_VERIFY_INTERVAL": ("remediation_verify_interval", 1),
            "AEGIS_KUBERNETES_MIN_REPLICAS": ("kubernetes_min_replicas", 1),
            "AEGIS_KUBERNETES_MAX_REPLICAS": ("kubernetes_max_replicas", 1),
            "AEGIS_WEBHOOK_TIMEOUT_SECONDS": ("webhook_timeout_seconds", 1),
            "AEGIS_WEBHOOK_MAX_ATTEMPTS": ("webhook_max_attempts", 1),
            "AEGIS_WEBHOOK_BACKOFF_MS": ("webhook_backoff_ms", 0),
            "AEGIS_SMTP_PORT": ("smtp_port", 1),
        }
        for env_name, (attr, minimum) in minimums.items():
            value = getattr(self, attr)
            if not isinstance(value, int) or isinstance(value, bool):
                problems.append(f"{env_name} must be an integer, got {value!r}")
            elif value < minimum:
                problems.append(f"{env_name} must be at least {minimum}, got {value}")
            elif attr in ("port", "smtp_port") and value > MAX_PORT:
                problems.append(f"{env_name} must be at most {MAX_PORT}, got {value}")
            elif attr == "shutdown_grace_seconds" and value > MAX_SHUTDOWN_GRACE_SECONDS:
                problems.append(
                    f"{env_name} must be at most {MAX_SHUTDOWN_GRACE_SECONDS}, got {value}"
                )
            elif attr == "remediation_max_attempts" and value > MAX_REMEDIATION_ATTEMPTS:
                problems.append(
                    f"{env_name} must be at most {MAX_REMEDIATION_ATTEMPTS}, got {value}"
                )
            elif attr == "webhook_max_attempts" and value > MAX_WEBHOOK_ATTEMPTS:
                problems.append(
                    f"{env_name} must be at most {MAX_WEBHOOK_ATTEMPTS}, got {value}"
                )
        if not isinstance(self.remediation_dry_run, bool):
            problems.append(
                f"AEGIS_REMEDIATION_DRY_RUN must be true or false, got {self.remediation_dry_run!r}"
            )
        problems.extend(self._kubernetes_problems())
        problems.extend(self._kubernetes_diagnostics_problems())
        if not isinstance(self.allow_unauthenticated, bool):
            problems.append(
                "AEGIS_ALLOW_UNAUTHENTICATED must be true or false, "
                f"got {self.allow_unauthenticated!r}"
            )
        problems.extend(self._load_catalog())
        problems.extend(self._signal_source_problems())
        problems.extend(self._allowed_actions_problems())
        for origin in self.cors_origins:
            problem = _origin_problem(origin)
            if problem:
                problems.append(f"AEGIS_CORS_ORIGINS entry {origin!r} {problem}")
        for host in self._extra_allowed_hosts:
            if not _HOST_PATTERN.fullmatch(host):
                problems.append(
                    f"AEGIS_ALLOWED_HOSTS entry {host!r} must be a bare hostname such as "
                    "ops.example.com or *.example.com (no scheme, port or path)"
                )
        if problems:
            raise SettingsError(
                "Invalid configuration:\n" + "\n".join(f"  - {item}" for item in problems)
            )

    @property
    def openai_address(self) -> str:
        """Where OpenAI-format requests go: OPENAI_BASE_URL, or the public service when it is blank."""
        return self.openai_base_url.strip() or PUBLIC_OPENAI_URL

    def _oidc_problems(self) -> list[str]:
        """Describe what is missing or unsafe once AEGIS_OIDC_ISSUER turns single sign-on on."""
        if not self.oidc_issuer.strip():
            return []
        problems = []
        for env_name, value in (
            ("AEGIS_OIDC_ISSUER", self.oidc_issuer),
            ("AEGIS_OIDC_REDIRECT_URI", self.oidc_redirect_uri),
        ):
            if problem := oidc_url_problem(value):
                problems.append(f"{env_name} {problem}")
        if not self.oidc_client_id.strip():
            problems.append("AEGIS_OIDC_CLIENT_ID is required when AEGIS_OIDC_ISSUER is set")
        if not self.api_key.strip():
            problems.append("AEGIS_API_KEY is required when AEGIS_OIDC_ISSUER is set")
        if not isinstance(self.oidc_session_ttl_seconds, int) or self.oidc_session_ttl_seconds <= 0:
            problems.append(
                f"AEGIS_OIDC_SESSION_TTL_SECONDS must be a positive integer, got {self.oidc_session_ttl_seconds!r}"
            )
        try:
            self.oidc_role_mapping  # noqa: B018 - raises ValueError on a malformed mapping
        except ValueError as exc:
            problems.append(f"AEGIS_OIDC_ROLE_MAPPING {exc}")
        if not isinstance(self.oidc_allow_cross_host_endpoints, bool):
            problems.append(
                "AEGIS_OIDC_ALLOW_CROSS_HOST_ENDPOINTS must be true or false, "
                f"got {self.oidc_allow_cross_host_endpoints!r}"
            )
        try:
            self.oidc_default_role  # noqa: B018 - raises ValueError on an unknown role
        except ValueError:
            roles = ", ".join(role.value for role in Role)
            problems.append(f"AEGIS_OIDC_DEFAULT_ROLE must be empty or one of {roles}, got {self.oidc_default_role_raw!r}")
        return problems

    @property
    def oidc_default_role(self) -> Role | None:
        """The role for a user in no mapped group, or None to refuse them; raises ValueError for an unknown role."""
        value = self.oidc_default_role_raw.strip()
        return Role(value) if value else None

    @property
    def oidc_role_mapping(self) -> dict[str, Role]:
        """The role each IdP group grants; raises ValueError for an entry that is not group=role."""
        mapping: dict[str, Role] = {}
        for entry in self.oidc_role_mapping_raw.split(","):
            entry = entry.strip()
            if not entry:
                continue
            group, separator, role = (part.strip() for part in entry.partition("="))
            try:
                if not group or not separator:
                    raise ValueError
                mapping[group] = Role(role)
            except ValueError:
                roles = ", ".join(role.value for role in Role)
                raise ValueError(f"entries must look like group=role with a role of {roles}, got {entry!r}") from None
        return mapping

    def _backend_credential_problems(self) -> list[str]:
        """Credentials become HTTP headers, so they must be well-formed and unambiguous."""
        problems: list[str] = []
        for prefix, token, user, password in (
            ("PROMETHEUS", self.prometheus_bearer_token, self.prometheus_username, self.prometheus_password),
            ("LOKI", self.loki_bearer_token, self.loki_username, self.loki_password),
        ):
            values = {"BEARER_TOKEN": token, "USERNAME": user, "PASSWORD": password}
            for suffix, value in values.items():
                if not isinstance(value, str):
                    problems.append(f"{prefix}_{suffix} must be text")
                elif _CONTROL_CHARS.search(value):
                    problems.append(f"{prefix}_{suffix} must not contain control characters")
            if not all(isinstance(value, str) for value in values.values()):
                continue
            if ":" in user:
                problems.append(f"{prefix}_USERNAME must not contain ':'")
            if bool(user) != bool(password):
                problems.append(f"{prefix}_USERNAME and {prefix}_PASSWORD must be set together")
            if token and (user or password):
                problems.append(
                    f"Set {prefix}_BEARER_TOKEN or {prefix}_USERNAME and {prefix}_PASSWORD, not both"
                )
        tenant = self.loki_tenant_id
        if not isinstance(tenant, str) or (tenant and not _TENANT_PATTERN.fullmatch(tenant)):
            problems.append(
                "LOKI_TENANT_ID must be up to 150 letters, digits or !-_.*'()| characters, "
                f"got {tenant!r}"
            )
        return problems

    def _source_problems(self) -> list[str]:
        """Datadog and CloudWatch credentials become request headers: complete, clean and over https."""
        problems: list[str] = []
        credentials = {
            "AEGIS_DATADOG_API_KEY": self.datadog_api_key,
            "AEGIS_DATADOG_APP_KEY": self.datadog_app_key,
            "AEGIS_CLOUDWATCH_ACCESS_KEY_ID": self.cloudwatch_access_key_id,
            "AEGIS_CLOUDWATCH_SECRET_ACCESS_KEY": self.cloudwatch_secret_access_key,
            "AEGIS_CLOUDWATCH_SESSION_TOKEN": self.cloudwatch_session_token,
        }
        for name, value in credentials.items():
            if _CONTROL_CHARS.search(value):
                problems.append(f"{name} must not contain control characters")
        if bool(self.datadog_api_key) != bool(self.datadog_app_key):
            problems.append("AEGIS_DATADOG_API_KEY and AEGIS_DATADOG_APP_KEY must be set together")
        if self.datadog_api_key:
            problem = oidc_url_problem(self.datadog_url)
            if problem:
                problems.append(f"AEGIS_DATADOG_URL {problem}")
        cloudwatch = (
            self.cloudwatch_region,
            self.cloudwatch_access_key_id,
            self.cloudwatch_secret_access_key,
        )
        if any(cloudwatch) and not all(cloudwatch):
            problems.append(
                "AEGIS_CLOUDWATCH_REGION, AEGIS_CLOUDWATCH_ACCESS_KEY_ID and "
                "AEGIS_CLOUDWATCH_SECRET_ACCESS_KEY must be set together"
            )
        if self.cloudwatch_session_token and not self.cloudwatch_access_key_id:
            problems.append("AEGIS_CLOUDWATCH_SESSION_TOKEN needs AEGIS_CLOUDWATCH_ACCESS_KEY_ID")
        if self.cloudwatch_region and not _REGION_PATTERN.fullmatch(self.cloudwatch_region):
            problems.append(
                f"AEGIS_CLOUDWATCH_REGION must look like eu-west-1, got {self.cloudwatch_region!r}"
            )
        if self.cloudwatch_url:
            problem = oidc_url_problem(self.cloudwatch_url)
            if problem:
                problems.append(f"AEGIS_CLOUDWATCH_URL {problem}")
        return problems

    def _channel_problems(self) -> list[str]:
        """Opsgenie, Teams and email credentials: clean, https, complete, never echoed back."""
        problems: list[str] = []
        secrets = {
            "AEGIS_OPSGENIE_API_KEY": self.opsgenie_api_key,
            "AEGIS_TEAMS_WEBHOOK_URL": self.teams_webhook_url,
            "AEGIS_SMTP_USERNAME": self.smtp_username,
            "AEGIS_SMTP_PASSWORD": self.smtp_password,
        }
        for name, value in secrets.items():
            if _CONTROL_CHARS.search(value):
                problems.append(f"{name} must not contain control characters")
            elif len(value) > MAX_CHANNEL_KEY_CHARS:
                problems.append(f"{name} must be at most {MAX_CHANNEL_KEY_CHARS} characters")
        if self.opsgenie_api_key:
            problem = oidc_url_problem(self.opsgenie_url)
            if problem:
                problems.append(f"AEGIS_OPSGENIE_URL {problem}")
        if self.teams_webhook_url:
            problem = oidc_url_problem(self.teams_webhook_url)
            if problem:
                problems.append(f"AEGIS_TEAMS_WEBHOOK_URL {problem}")
        email = (self.smtp_host, self.email_from, self.email_to)
        if any(email) and not all(email):
            problems.append("AEGIS_SMTP_HOST, AEGIS_EMAIL_FROM and AEGIS_EMAIL_TO must be set together")
        if self.smtp_host and not _SMTP_HOST_PATTERN.fullmatch(self.smtp_host):
            problems.append("AEGIS_SMTP_HOST must be a host name or address")
        if self.email_from and not _EMAIL_PATTERN.fullmatch(self.email_from):
            problems.append("AEGIS_EMAIL_FROM must be an email address")
        if self.email_to and not all(
            _EMAIL_PATTERN.fullmatch(address) for address in email_recipients(self.email_to)
        ):
            problems.append("AEGIS_EMAIL_TO must be a comma-separated list of email addresses")
        if self.smtp_security not in SMTP_SECURITY_MODES:
            problems.append(
                f"AEGIS_SMTP_SECURITY must be one of {', '.join(SMTP_SECURITY_MODES)}, "
                f"got {self.smtp_security!r}"
            )
        if bool(self.smtp_username) != bool(self.smtp_password):
            problems.append("AEGIS_SMTP_USERNAME and AEGIS_SMTP_PASSWORD must be set together")
        elif self.smtp_username and self.smtp_security == "none":
            problems.append(
                "AEGIS_SMTP_SECURITY must be starttls or ssl when SMTP credentials are set: "
                "they would cross the network in clear text"
            )
        return problems

    def _signal_source_problems(self) -> list[str]:
        """A signal read from a source with no credentials would never be readable: refuse it."""
        catalog: Catalog | None = getattr(self, "_catalog", None)
        if catalog is None:
            return []
        configured = {
            "prometheus": True,
            "datadog": bool(self.datadog_api_key),
            "cloudwatch": bool(self.cloudwatch_access_key_id),
        }
        variables = {"datadog": "AEGIS_DATADOG_API_KEY", "cloudwatch": "AEGIS_CLOUDWATCH_ACCESS_KEY_ID"}
        return [
            f"catalog signal {signal.name!r} reads from {signal.source}, which needs "
            f"{variables[signal.source]} and the other {signal.source} settings"
            for signal in catalog.signals
            if not configured[signal.source]
        ]

    def _pause_window_problems(self) -> list[str]:
        problems = []
        for env_name, raw in (
            ("AEGIS_WEBHOOK_PAUSE_WINDOWS", self.webhook_pause_windows),
            ("AEGIS_SLACK_PAUSE_WINDOWS", self.slack_pause_windows),
            ("AEGIS_PAGERDUTY_PAUSE_WINDOWS", self.pagerduty_pause_windows),
            ("AEGIS_OPSGENIE_PAUSE_WINDOWS", self.opsgenie_pause_windows),
            ("AEGIS_TEAMS_PAUSE_WINDOWS", self.teams_pause_windows),
            ("AEGIS_EMAIL_PAUSE_WINDOWS", self.email_pause_windows),
        ):
            problems.extend(pause_window_problems(raw, env_name))
        return problems

    def _notification_timezone_problems(self) -> list[str]:
        name = self.notification_timezone
        if not isinstance(name, str) or not name.strip():
            return [
                "AEGIS_NOTIFICATION_TIMEZONE must name an IANA timezone such as UTC or "
                "Europe/Berlin"
            ]
        try:
            resolve_timezone(name)
        except (ZoneInfoNotFoundError, ValueError):
            return [
                "AEGIS_NOTIFICATION_TIMEZONE must name a known IANA timezone such as UTC "
                f"or Europe/Berlin, got {name!r}"
            ]
        return []

    def _load_catalog(self) -> list[str]:
        """Build the catalog; a broken catalog file is reported, never silently replaced."""
        if self.catalog_path:
            try:
                catalog = load_catalog(self.catalog_path, self.slo_target)
            except CatalogError as exc:
                return [f"AEGIS_CATALOG_PATH {exc}"]
            except TypeError:  # the SLO target is not a number, and its own check says so
                return []
        else:
            try:
                catalog = demo_catalog(
                    self.checkout_url,
                    self.inventory_url,
                    slo_target=self.slo_target,
                    slo_burn_window=self.slo_burn_window,
                    slo_burn_threshold=self.slo_burn_threshold,
                )
            except (ValueError, TypeError):
                # The URL or SLO values are invalid, and their own checks already say so.
                return []
        # Not a dataclass field: it is derived, so replace() and equality ignore it.
        object.__setattr__(self, "_catalog", catalog)
        return []

    @property
    def catalog(self) -> Catalog:
        """The services, signals and causes Aegis works with."""
        catalog: Catalog | None = getattr(self, "_catalog", None)
        if catalog is None:  # only reachable on an instance that failed validation
            raise SettingsError("Settings were not validated; there is no catalog")
        return catalog

    @property
    def _default_allowlist(self) -> bool:
        """Whether no allowlist was configured, so every catalog service may be acted on."""
        return self.remediation_allowed_actions_raw == DEFAULT_REMEDIATION_ALLOWED

    def _allowed_actions_problems(self) -> list[str]:
        catalog: Catalog | None = getattr(self, "_catalog", None)
        if catalog is None or self._default_allowlist:
            return []
        entries = [item.strip() for item in self.remediation_allowed_actions_raw.split(",") if item.strip()]
        if not entries:
            return ["AEGIS_REMEDIATION_ALLOWED_ACTIONS must list at least one target:action pair"]
        actions = {action.value for action in RemediationAction}
        targets = set(catalog.remediation_targets)
        problems = []
        for entry in entries:
            target, _, action = entry.partition(":")
            if action in KUBERNETES_ACTIONS:
                problems.extend(self._kubernetes_entry_problems(entry, target, catalog))
            elif target not in targets or action not in actions:
                problems.append(
                    f"AEGIS_REMEDIATION_ALLOWED_ACTIONS entry {entry!r} must be "
                    f"target:action with target in {sorted(targets)} (catalog services "
                    f"with an admin_url) and action in {sorted(actions)}"
                )
        return problems

    def _kubernetes_entry_problems(self, entry: str, target: str, catalog: Catalog) -> list[str]:
        """Why a target:action entry for a Kubernetes action cannot be honoured."""
        prefix = f"AEGIS_REMEDIATION_ALLOWED_ACTIONS entry {entry!r}"
        if self.kubernetes_enabled is not True:
            return [f"{prefix} needs AEGIS_KUBERNETES_ENABLED=true"]
        spec = catalog.kubernetes_targets.get(target)
        if spec is None:
            return [
                f"{prefix} must name a catalog service with a kubernetes entry "
                f"({sorted(catalog.kubernetes_targets)})"
            ]
        if spec.namespace not in self.kubernetes_namespaces:
            return [f"{prefix}: namespace {spec.namespace!r} is not in AEGIS_KUBERNETES_NAMESPACES"]
        return []

    def _kubernetes_api_problems(self) -> list[str]:
        """Why the API server cannot be called, for remediation and diagnostics alike."""
        problems = []
        if problem := oidc_url_problem(self.kubernetes_api_url):
            problems.append(f"AEGIS_KUBERNETES_API_URL {problem}")
        if not self.kubernetes_token_file.strip():
            problems.append("AEGIS_KUBERNETES_TOKEN_FILE must name the ServiceAccount token file")
        return problems

    def _kubernetes_diagnostics_problems(self) -> list[str]:
        enabled = self.kubernetes_diagnostics_enabled
        if not isinstance(enabled, bool):
            return [f"AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED must be true or false, got {enabled!r}"]
        if not enabled:
            return []
        # Remediation reports the API settings itself when it is on too.
        problems = [] if self.kubernetes_enabled is True else self._kubernetes_api_problems()
        if not self.kubernetes_diagnostics_namespaces:
            problems.append(
                "AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES must list at least one namespace "
                "when Kubernetes diagnostics are enabled"
            )
        problems.extend(
            f"AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES entry {name!r} must be a Kubernetes namespace name"
            for name in self.kubernetes_diagnostics_namespaces
            if not _KUBERNETES_NAME_PATTERN.fullmatch(name)
        )
        return problems

    def _kubernetes_problems(self) -> list[str]:
        if not isinstance(self.kubernetes_enabled, bool):
            return [f"AEGIS_KUBERNETES_ENABLED must be true or false, got {self.kubernetes_enabled!r}"]
        if not self.kubernetes_enabled:
            return []
        problems = self._kubernetes_api_problems()
        if not self.kubernetes_namespaces:
            problems.append("AEGIS_KUBERNETES_NAMESPACES must list at least one namespace when Kubernetes is enabled")
        problems.extend(
            f"AEGIS_KUBERNETES_NAMESPACES entry {name!r} must be a Kubernetes namespace name"
            for name in self.kubernetes_namespaces
            if not _KUBERNETES_NAME_PATTERN.fullmatch(name)
        )
        low, high = self.kubernetes_min_replicas, self.kubernetes_max_replicas
        if isinstance(low, int) and isinstance(high, int) and low > high:
            problems.append("AEGIS_KUBERNETES_MIN_REPLICAS must not exceed AEGIS_KUBERNETES_MAX_REPLICAS")
        return problems

    @staticmethod
    def _url_problem(value: str, *, show_value: bool = True) -> str | None:
        suffix = f", got {value!r}" if show_value else ""
        try:
            parts = urlsplit(value)
            parts.port  # noqa: B018 - raises ValueError on a malformed port
        except ValueError:
            return f"must be a valid http(s) URL{suffix}"
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return f"must be an http(s) URL such as http://host:9090{suffix}"
        return None

    def pause_windows_for(self, destination: str) -> tuple[tuple[int, int], ...]:
        """Validated daily pause windows for one destination, in notification_timezone."""
        raw = {
            "webhook": self.webhook_pause_windows,
            "slack": self.slack_pause_windows,
            "pagerduty": self.pagerduty_pause_windows,
            "opsgenie": self.opsgenie_pause_windows,
            "teams": self.teams_pause_windows,
            "email": self.email_pause_windows,
        }.get(destination, "")
        return parse_pause_windows(raw)

    @property
    def notification_tz(self) -> tzinfo:
        """The zone daily quiet windows are evaluated in."""
        return resolve_timezone(self.notification_timezone)

    @property
    def cors_origins(self) -> tuple[str, ...]:
        """Browser origins allowed to call the API cross-origin; empty means same-origin only."""
        return tuple(item.strip().rstrip("/") for item in self.cors_origins_raw.split(",") if item.strip())

    @property
    def trusted_proxies(self) -> str:
        """AEGIS_FORWARDED_ALLOW_IPS as uvicorn's comma-separated list; empty when unset."""
        return ",".join(item.strip() for item in self.forwarded_allow_ips.split(","))

    def _forwarded_allow_ips_problems(self) -> list[str]:
        if not self.forwarded_allow_ips.strip():
            return []
        entries = [item.strip() for item in self.forwarded_allow_ips.split(",")]
        if entries == ["*"]:
            return []
        problems = []
        for entry in entries:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError:
                problems.append(
                    f"AEGIS_FORWARDED_ALLOW_IPS entry {entry!r} is not an IP address or "
                    "CIDR network (use * alone to trust every peer)"
                )
        return problems

    @property
    def _extra_allowed_hosts(self) -> tuple[str, ...]:
        return tuple(item.strip() for item in self.allowed_hosts_raw.split(",") if item.strip())

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        """Host header values the API answers to: the defaults plus AEGIS_ALLOWED_HOSTS."""
        return (*DEFAULT_ALLOWED_HOSTS, *self._extra_allowed_hosts)

    @property
    def kubernetes_namespaces(self) -> tuple[str, ...]:
        """The namespaces Kubernetes remediation may act in."""
        return tuple(item.strip() for item in self.kubernetes_namespaces_raw.split(",") if item.strip())

    @property
    def kubernetes_scope(self) -> KubernetesScope | None:
        """What Kubernetes remediation may touch, or None while it is off."""
        if not self.kubernetes_enabled:
            return None
        return KubernetesScope(
            targets=self.catalog.kubernetes_targets,
            namespaces=frozenset(self.kubernetes_namespaces),
            min_replicas=self.kubernetes_min_replicas,
            max_replicas=self.kubernetes_max_replicas,
            api_url=self.kubernetes_api_url,
            token_file=self.kubernetes_token_file,
            ca_file=self.kubernetes_ca_file,
            timeout_seconds=self.remediation_timeout_seconds,
        )

    @property
    def kubernetes_diagnostics_namespaces(self) -> tuple[str, ...]:
        """The namespaces diagnostics may read."""
        raw = self.kubernetes_diagnostics_namespaces_raw
        return tuple(item.strip() for item in raw.split(",") if item.strip())

    @property
    def kubernetes_diagnostics_scope(self) -> DiagnosticsScope | None:
        """What diagnostics may read, or None while they are off."""
        if not self.kubernetes_diagnostics_enabled:
            return None
        namespaces = self.kubernetes_diagnostics_namespaces
        return DiagnosticsScope(
            targets={
                service: spec
                for service, spec in self.catalog.kubernetes_targets.items()
                if spec.namespace in namespaces
            },
            api_url=self.kubernetes_api_url,
            token_file=self.kubernetes_token_file,
            ca_file=self.kubernetes_ca_file,
            timeout_seconds=self.remediation_timeout_seconds,
        )

    @property
    def remediation_allowed_actions(self) -> frozenset[tuple[str, str]]:
        """The (target, action) pairs the executor may run."""
        if self._default_allowlist:
            return frozenset(
                (target, action.value)
                for target in self.catalog.remediation_targets
                for action in ADMIN_ACTIONS
            )
        pairs = (
            item.strip().partition(":")
            for item in self.remediation_allowed_actions_raw.split(",")
            if item.strip()
        )
        return frozenset((target, action) for target, _, action in pairs)

    def ensure_dirs(self) -> None:
        """Create required directories if they don't exist."""
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.log_dir).mkdir(parents=True, exist_ok=True)
        Path(self.runbook_dir).mkdir(parents=True, exist_ok=True)
