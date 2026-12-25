"""Pydantic models for type-safe data structures in Aegis."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Pydantic resolves field annotations at class creation, so Role cannot move under TYPE_CHECKING.
from aegis.rbac import Role  # noqa: TC001

# The telemetry backends a catalog signal can be read from.
Source = Literal["prometheus", "datadog", "cloudwatch"]

# How often a signal's usual pattern repeats.
Season = Literal["day", "week"]

# ─── Enums ────────────────────────────────────────────────────────────────────

class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RECOMMENDATION_PENDING = "recommendation_pending"
    APPROVED = "approved"
    EXECUTING = "executing"
    RESOLVED = "resolved"
    CLOSED = "closed"


class ExecutionState(StrEnum):
    """Lifecycle of one remediation execution record (one per idempotency key)."""

    IN_FLIGHT = "in_flight"
    SUCCEEDED = "succeeded"
    FAILED = "failed"  # known not to have been applied; safe to try again
    UNKNOWN = "unknown"  # may have been applied; must be reconciled before another attempt


class VerificationState(StrEnum):
    """Outcome of re-checking the triggering signal after a successful action."""

    VERIFYING = "verifying"
    VERIFIED = "verified"
    FAILED = "failed"  # the action succeeded but the signal still fires: escalated
    UNVERIFIED = "unverified"  # the signal could not be read in the window: escalated


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InvestigationMode(StrEnum):
    LOCAL_FALLBACK = "local_fallback"
    LLM_TOOL_CALLING = "llm_tool_calling"


# Incident vocabulary shared by detection (which raises these) and remediation (which refuses them).
# Root cause under which prolonged telemetry blindness is recorded.
BLIND_ROOT = "telemetry:blind"
# Root causes of incidents filed from Alertmanager notifications start with this. The polling
# engine never sees their signal, so it must not auto-resolve them, and Aegis has no fix for them.
ALERTMANAGER_ROOT_PREFIX = "alertmanager:"


class RemediationAction(StrEnum):
    CLEAR_FAULT = "clear_fault"
    SCALE_SIMULATION = "scale_simulation"
    RESTART_DEPLOYMENT = "restart_deployment"
    SCALE_DEPLOYMENT = "scale_deployment"
    ROLLBACK_DEPLOYMENT = "rollback_deployment"


# Actions that go through Kubernetes. They are never in the default allowlist: each
# (target, action) pair has to be listed in AEGIS_REMEDIATION_ALLOWED_ACTIONS.
KUBERNETES_ACTIONS = frozenset(
    {
        RemediationAction.RESTART_DEPLOYMENT.value,
        RemediationAction.SCALE_DEPLOYMENT.value,
        RemediationAction.ROLLBACK_DEPLOYMENT.value,
    }
)


# ─── Evidence & Investigation ─────────────────────────────────────────────────

class Evidence(BaseModel):
    source: str
    label: str
    detail: str
    # When the evidence was observed, if its source says.
    at: str | None = None


class Recommendation(BaseModel):
    action: RemediationAction
    # A catalog service name; the executor checks it against the catalog before acting.
    target: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,62}$")
    parameters: dict[str, Any] = Field(default_factory=dict)
    reason: str = ""


class ReviewableRecommendation(Recommendation):
    """A recommendation as a person reviews it. Aegis fills in where the action goes, without credentials."""

    destination: dict[str, str] | None = None


def recommendation_revision(recommendation: dict[str, Any] | None) -> str | None:
    """Identify what a recommendation would do: its action, target, parameters and destination.

    An approval names the revision the person reviewed. The wording of `reason` is left out, so a
    re-investigation that reaches the same fix keeps the revision. None without a recommendation.
    """
    if not recommendation:
        return None
    identity = json.dumps(
        [
            recommendation.get("action"),
            recommendation.get("target"),
            recommendation.get("parameters") or {},
            recommendation.get("destination"),
        ],
        sort_keys=True,
    )
    return hashlib.sha256(identity.encode()).hexdigest()[:32]


def approved_revision(approval: dict[str, Any] | None) -> str | None:
    """The revision an approval covers, or None when the approval cannot be tied to one.

    Approvals stored by releases that did not record the reviewed revision, and any whose stored
    recommendation is missing or is not the one the revision names, are not proof of what a
    person reviewed.
    """
    if not approval:
        return None
    reviewed = approval.get("recommendation_revision")
    if not isinstance(reviewed, str) or reviewed != recommendation_revision(approval.get("recommendation")):
        return None
    return reviewed


class KubernetesFinding(BaseModel):
    workload: str
    namespace: str
    resource: str
    condition: str
    evidence: list[str]
    observed_at: str | None = None
    next_steps: list[str]


class KubernetesReport(BaseModel):
    """What the pods of one catalog service's Deployment showed when they were read."""

    service: str
    namespace: str
    workload: str
    checked_at: str
    findings: list[KubernetesFinding] = Field(default_factory=list)
    # What was checked and found quiet, or could not be read.
    notes: list[str] = Field(default_factory=list)


class Investigation(BaseModel):
    mode: InvestigationMode
    hypothesis: str
    confidence: str = Field(pattern="^(low|medium|high)$")
    evidence: list[Evidence] = Field(default_factory=list)
    # None when no safe automated action exists (telemetry blind, checkout not answering).
    recommendation: ReviewableRecommendation | None = None
    next_checks: list[str] = Field(default_factory=list)
    # What could not be collected or is not established.
    unknowns: list[str] = Field(default_factory=list)
    # The catalog service an Alertmanager incident was matched to.
    service: str | None = None
    kubernetes: list[KubernetesReport] = Field(default_factory=list)
    tools_used: list[str] = Field(default_factory=list)
    generated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    fallback_reason: str | None = None


# ─── API Requests ─────────────────────────────────────────────────────────────

class ChaosRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: Literal["checkout", "inventory"]
    fault: Literal["latency", "errors", "dependency", "cpu"]
    duration_seconds: float = Field(default=60, ge=1, le=900)
    intensity: float = Field(default=1, ge=0.1, le=10)


class ApproverRequest(BaseModel):
    """Approver names are stored in events and the audit log and rendered in the UI, so keep them plain."""

    model_config = ConfigDict(extra="forbid")

    approver: str = Field(
        default="human-operator", min_length=2, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._@+-]*$"
    )


class ApprovalRequest(ApproverRequest):
    """`recommendation_revision` is the one read with the recommendation the person reviewed."""

    recommendation_revision: str = Field(min_length=1, max_length=64)


class ReviewedIncident(BaseModel):
    """One entry of a batch approval: the incident and the recommendation revision reviewed."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=64)
    recommendation_revision: str = Field(min_length=1, max_length=64)


class BatchApprovalRequest(ApproverRequest):
    """Only the incidents listed here are approved, each at the revision that was reviewed."""

    incidents: list[ReviewedIncident] = Field(min_length=1, max_length=500)

    @field_validator("incidents")
    @classmethod
    def _each_incident_once(cls, incidents: list[ReviewedIncident]) -> list[ReviewedIncident]:
        if len({incident.id for incident in incidents}) != len(incidents):
            raise ValueError("an incident is listed more than once")
        return incidents


class ExecuteRequest(ApproverRequest):
    """`recommendation_revision` is the approved one the person saw; any other is refused."""

    recommendation_revision: str = Field(min_length=1, max_length=64)


class AlertmanagerAlert(BaseModel):
    """One alert of an Alertmanager webhook (payload version 4); fields Aegis does not use are ignored."""

    status: Literal["firing", "resolved"] = "firing"
    labels: dict[str, str] = Field(default_factory=dict)
    annotations: dict[str, str] = Field(default_factory=dict)
    startsAt: str | None = None  # noqa: N815  (Alertmanager's field name)
    endsAt: str | None = None  # noqa: N815
    fingerprint: str | None = None


class AlertmanagerWebhook(BaseModel):
    """The body Alertmanager POSTs to a webhook receiver."""

    alerts: list[AlertmanagerAlert] = Field(max_length=500)


class ResolveRequest(ApproverRequest):
    """Closing an incident by hand records who did it and why."""

    note: str = Field(min_length=3, max_length=500)


class PrincipalCreateRequest(BaseModel):
    """A named operator and the role their new token will carry."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(
        min_length=2, max_length=80, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._@+-]*$"
    )
    role: Role


class NotificationTestRequest(BaseModel):
    """Queue a synthetic delivery without opening an incident."""

    model_config = ConfigDict(extra="forbid")

    destination: Literal["webhook", "slack", "pagerduty", "opsgenie", "teams", "email", "all"] = "all"


class NotificationWindowsRequest(BaseModel):
    """Save one destination's daily quiet windows, or reset them to the configured value."""

    model_config = ConfigDict(extra="forbid")

    windows: str = Field(default="", max_length=200)
    reset: bool = False


class FaultClearRequest(BaseModel):
    fault: str | None = Field(default=None, pattern="^(latency|errors|dependency|cpu)$")


class ScaleRequest(BaseModel):
    replicas: int = Field(default=1, ge=1, le=3)


# ─── API Responses ────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status: str = "ok"
    service: str


class ReadyResponse(BaseModel):
    """Readiness: "ok", "degraded" (optional dependency down), or "unavailable" (HTTP 503)."""

    status: str
    service: str
    checks: dict[str, str]


class ServiceStatus(BaseModel):
    name: str
    # None when Aegis has no direct way to tell (a service it only sees through its callers).
    available: bool | None
    status_code: int | None = None
    error: str | None = None
    detail: str | None = None


class TelemetryStatus(BaseModel):
    available: bool
    error: str | None = None
    status_code: int | None = None


class OverviewResponse(BaseModel):
    incidents: list[dict[str, Any]]
    open_incidents: int
    mttr_seconds: float | None
    resolved_incidents: int
    agent_assisted_rate: float | None
    slos: list[dict[str, Any]]
    services: list[ServiceStatus]
    telemetry: dict[str, TelemetryStatus]


class ChaosResponse(BaseModel):
    status: str = "injected"
    service: str
    result: dict[str, Any]


class InvestigateResponse(BaseModel):
    incident_id: str
    investigation: Investigation


class ApprovalResponse(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    root_cause_key: str
    first_seen: str
    last_seen: str
    resolved_at: str | None
    data: dict[str, Any]
    events: list[dict[str, Any]]
    recommendation_revision: str | None
    approved_revision: str | None


class ExecuteResponse(BaseModel):
    """"executed", "already_executed" (this approval ran before) or "dry_run" (nothing changed)."""

    status: str = "executed"
    incident_id: str
    action: str
    target: str
    result: dict[str, Any]
    idempotency_key: str | None = None
    attempts: int | None = None
    verification: str | None = None


class MetricSnapshot(BaseModel):
    name: str
    # From the catalog signal of the same name, when there is one.
    title: str | None = None
    threshold: float | None = None
    direction: Literal["gt", "lt"] | None = None
    query: str
    value: float | None
    series: list[dict[str, Any]] = Field(default_factory=list)
    source: str = "prometheus"
    error: str | None = None


class SLOSnapshot(BaseModel):
    name: str
    target: float
    actual: float | None
    error_budget_remaining: float | None
    burn_rate: float | None = None
    window: str


class Runbook(BaseModel):
    slug: str
    title: str


# ─── Engine ───────────────────────────────────────────────────────────────────

class AlertRule(BaseModel):
    name: str
    title: str
    severity: Severity
    query: str
    threshold: float
    root_cause_key: str
    direction: str = "gt"
    # Which backend answers `query`.
    source: Source = "prometheus"
    # How often the signal repeats itself, for its anomaly score.
    season: Season | None = None

    def fires(self, value: float | None) -> bool:
        if value is None:
            return False
        return value > self.threshold if self.direction == "gt" else value < self.threshold


class AnomalyResult(BaseModel):
    value: float
    baseline: float | None
    z_score: float | None
    anomalous: bool
