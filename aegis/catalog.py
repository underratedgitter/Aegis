"""The service catalog: which services Aegis watches, what it reads, and how it explains a fault.

Detection rules, dependency correlation, runbook choice, the remediation allowlist, the
metric panel and the SLO are all derived from it. With no AEGIS_CATALOG_PATH the built-in
catalog describes the bundled checkout/inventory demo; a TOML file describes any other
system (see examples/payments-catalog.toml).
"""

from __future__ import annotations

import re
import tomllib
from collections import Counter
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from aegis.models import BLIND_ROOT, AlertRule, Season, Severity, Source
from aegis.queries import (
    CHECKOUT_CPU_BURN,
    CHECKOUT_DOWN,
    CHECKOUT_ERROR_RATE,
    CHECKOUT_ERRORS,
    CHECKOUT_P95_LATENCY,
    CHECKOUT_REQUESTS,
    DEPENDENCY_ERROR_THRESHOLD,
    INVENTORY_DEPENDENCY_ERRORS,
    SLO_BURN_THRESHOLD,
    SLO_BURN_WINDOW,
    SLO_TARGET,
    SNAPSHOT_QUERIES,
    build_slo_burn_rate,
)
from aegis.slo import BURN_ALERTS, WINDOW_TOKEN, BurnAlert, burn_rate_query

NAME = r"^[a-z][a-z0-9_-]{0,62}$"
# A Kubernetes DNS label: namespaces and Deployment names end up in an API path, so nothing else is allowed.
KUBERNETES_NAME = r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$"
CAUSE_KEY = r"^[a-z][a-z0-9_:.-]{0,127}$"
GENERIC_NEXT_CHECKS = (
    "Confirm the signals that fired return below threshold",
    "Watch the incident for two healthy polling cycles",
)


class CatalogError(ValueError):
    """The catalog file is missing, unreadable or inconsistent."""


class _Spec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class KubernetesSpec(_Spec):
    """Where a service runs: the Deployment Aegis may restart, scale or roll back."""

    namespace: str = Field(pattern=KUBERNETES_NAME)
    deployment: str = Field(pattern=KUBERNETES_NAME)


class ServiceSpec(_Spec):
    """A service Aegis watches."""

    name: str = Field(pattern=NAME)
    # Base URL of a service implementing the Aegis admin API (GET /healthz,
    # POST /admin/faults/clear, POST /admin/scale). Without one Aegis only advises.
    admin_url: str | None = None
    # Faults clear_fault may clear on this service.
    faults: tuple[str, ...] = ()
    # The signal saying the service answers scrapes; it decides whether an empty
    # reading of the service's other signals is quiet or missing data. Required for a
    # service that owns signals: without it a dead job would read as quiet forever.
    liveness: str | None = None
    # LogQL stream selector for the service's logs in Loki, e.g. {job="payments"}.
    # Without one, logs are read from <name>.jsonl in AEGIS_LOG_DIR (the demo's files).
    logs: str | None = Field(default=None, max_length=1000)
    # The Deployment behind the service. Only used when AEGIS_KUBERNETES_ENABLED is true and
    # AEGIS_REMEDIATION_ALLOWED_ACTIONS lists a Kubernetes action for this service.
    kubernetes: KubernetesSpec | None = None


class SignalSpec(_Spec):
    """One reading that opens an incident when it crosses its threshold."""

    name: str = Field(pattern=NAME)
    title: str = Field(min_length=1, max_length=200)
    severity: Severity
    # PromQL by default; a Datadog metrics query or a CloudWatch Metrics Insights query when
    # `source` says so (the source's credentials are then required in Settings).
    source: Source = "prometheus"
    query: str = Field(min_length=1, max_length=4000)
    threshold: float
    direction: Literal["gt", "lt"] = "gt"
    # Set for a signal with a daily or weekly pattern: its anomaly score then compares a reading
    # with the same time in past seasons.
    season: Season | None = None
    # The service whose telemetry this is, and the cause it points to.
    service: str
    cause: str
    # Runbook and fault to prefer when this signal fired for its own cause.
    runbook: str | None = Field(default=None, pattern=NAME)
    fault: str | None = None

    def rule(self) -> AlertRule:
        return AlertRule(
            name=self.name,
            title=self.title,
            severity=self.severity,
            query=self.query,
            threshold=self.threshold,
            root_cause_key=self.cause,
            direction=self.direction,
            source=self.source,
            season=self.season,
        )


class CauseSpec(_Spec):
    """A root cause: the key incidents correlate on, and how Aegis explains and fixes it."""

    key: str = Field(pattern=CAUSE_KEY)
    hypothesis: str = Field(min_length=1, max_length=500)
    confidence: Literal["low", "medium", "high"] = "medium"
    runbook: str | None = Field(default=None, pattern=NAME)
    # The automated fix: clear `fault` on `target`, or restart / scale (to `replicas`) / roll back
    # the Deployment of the `target` service. Without a target and its fault, the cause is advisory.
    action: Literal["clear_fault", "restart_deployment", "scale_deployment", "rollback_deployment"] = "clear_fault"
    target: str | None = None
    fault: str | None = None
    replicas: int | None = Field(default=None, ge=1)
    reason: str | None = Field(default=None, max_length=500)
    next_checks: tuple[str, ...] = GENERIC_NEXT_CHECKS
    # Dependency correlation: while `via` breaches, these symptom signals are filed
    # under this cause rather than their own.
    absorbs: tuple[str, ...] = ()
    via: str | None = None


class SLOSpec(_Spec):
    """An availability SLO computed from request and error counts over the SLO window.

    `$window` in the queries stands for the window. With a `service` and `cause` the SLO also
    raises the burn-rate alerts of aegis/slo.py, filed under that cause.
    """

    name: str = Field(min_length=1, max_length=100)
    requests_query: str = Field(min_length=1, max_length=4000)
    errors_query: str = Field(min_length=1, max_length=4000)
    service: str | None = None
    cause: str | None = None

    @model_validator(mode="after")
    def _alertable(self) -> SLOSpec:
        if (self.service is None) != (self.cause is None):
            raise ValueError("burn-rate alerts need both service and cause")
        if self.service is not None:
            for field in ("requests_query", "errors_query"):
                if WINDOW_TOKEN not in getattr(self, field):
                    raise ValueError(f"burn-rate alerts need {WINDOW_TOKEN} in {field}")
        return self

    def burn_signals(self, target: float) -> tuple[SignalSpec, ...]:
        """The burn-rate alerts as signals reading the recorded ratios; none without a cause."""
        if self.service is None or self.cause is None:
            return ()
        return tuple(
            SignalSpec(
                name=alert.name,
                title=f"{self.name}: error budget burning over {alert.factor:g}x for {alert.long}",
                severity=alert.severity,
                query=burn_rate_query(self.name, alert, target),
                threshold=alert.factor,
                service=self.service,
                cause=self.cause,
            )
            for alert in BURN_ALERTS
        )


class Catalog(_Spec):
    services: tuple[ServiceSpec, ...] = Field(min_length=1)
    signals: tuple[SignalSpec, ...] = Field(min_length=1)
    causes: tuple[CauseSpec, ...] = Field(min_length=1)
    # Named queries for the metric panel and the investigator; defaults to every
    # signal except the liveness checks.
    metrics: dict[str, str] | None = None
    slo: SLOSpec | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Catalog:
        problems: list[str] = []
        for kind, names in (
            ("service", [s.name for s in self.services]),
            ("signal", [s.name for s in self.signals]),
            ("cause", [c.key for c in self.causes]),
        ):
            problems += [
                f"duplicate {kind} {name!r}" for name, n in Counter(names).items() if n > 1
            ]
        services = {s.name: s for s in self.services}
        signals = {s.name: s for s in self.signals}
        causes = {c.key: c for c in self.causes}

        for service in self.services:
            problems += [
                f"service {service.name!r}: fault {f!r} must match {NAME}"
                for f in service.faults
                if not _is_name(f)
            ]
            if service.admin_url is not None and not _is_http_url(service.admin_url):
                problems.append(f"service {service.name!r}: admin_url must be an http(s) URL")
            if service.logs is not None and not _is_selector(service.logs):
                problems.append(
                    f"service {service.name!r}: logs must be a LogQL stream selector such as "
                    '{job="payments"}'
                )
            if service.faults and service.admin_url is None:
                problems.append(f"service {service.name!r}: faults need an admin_url to clear them")
            if service.liveness is not None:
                live = signals.get(service.liveness)
                if live is None:
                    problems.append(
                        f"service {service.name!r}: unknown liveness signal {service.liveness!r}"
                    )
                elif live.service != service.name:
                    problems.append(
                        f"service {service.name!r}: liveness signal {live.name!r} belongs to {live.service!r}"
                    )

        owners = {s.service for s in self.signals}
        problems += [
            f"service {s.name!r}: owns signals, so it needs a liveness signal"
            for s in self.services
            if s.name in owners and s.liveness is None
        ]
        for signal in self.signals:
            if signal.service not in services:
                problems.append(f"signal {signal.name!r}: unknown service {signal.service!r}")
            cause = causes.get(signal.cause)
            if cause is None:
                problems.append(f"signal {signal.name!r}: unknown cause {signal.cause!r}")
            elif signal.fault is not None and cause.action != "clear_fault":
                problems.append(
                    f"signal {signal.name!r}: fault only applies to a cause whose action is clear_fault"
                )
            elif signal.fault is not None:
                problems += _fault_problems(
                    f"signal {signal.name!r}", signal.fault, cause.target, services
                )

        absorbed: Counter[str] = Counter()
        for cause in self.causes:
            if cause.key == BLIND_ROOT:
                problems.append(f"cause {cause.key!r} is reserved for telemetry blindness")
            if cause.target is not None and cause.target not in services:
                problems.append(f"cause {cause.key!r}: unknown target service {cause.target!r}")
            problems += _action_problems(cause, services)
            if cause.fault is not None and cause.action == "clear_fault":
                problems += _fault_problems(
                    f"cause {cause.key!r}", cause.fault, cause.target, services
                )
            for name in cause.absorbs:
                absorbed[name] += 1
                if name not in signals:
                    problems.append(f"cause {cause.key!r}: absorbs unknown signal {name!r}")
            if cause.absorbs and cause.via is None:
                problems.append(
                    f"cause {cause.key!r}: absorbs needs via, the signal measuring the dependency"
                )
            if cause.via is not None:
                via = signals.get(cause.via)
                if via is None:
                    problems.append(f"cause {cause.key!r}: via names unknown signal {cause.via!r}")
                elif via.direction != "gt":
                    problems.append(
                        f"cause {cause.key!r}: via signal {via.name!r} must use direction gt"
                    )
        problems += [
            f"signal {name!r} is absorbed by more than one cause"
            for name, n in absorbed.items()
            if n > 1
        ]
        problems += [
            f"metric {name!r} must match {NAME}"
            for name in (self.metrics or {})
            if not _is_name(name)
        ]
        if problems:
            raise ValueError("; ".join(problems))
        return self

    # ─── Lookups ───────────────────────────────────────────────────────────

    @property
    def burn_alerts(self) -> dict[str, BurnAlert]:
        """Signal name -> the burn-rate alert behind it, for a catalog whose SLO raises them."""
        if self.slo is None or self.slo.cause is None:
            return {}
        return {alert.name: alert for alert in BURN_ALERTS}

    def rules(self) -> tuple[AlertRule, ...]:
        """The alert rules, in catalog order."""
        return tuple(signal.rule() for signal in self.signals)

    def signal(self, name: str) -> SignalSpec | None:
        return next((s for s in self.signals if s.name == name), None)

    def cause(self, key: str) -> CauseSpec | None:
        return next((c for c in self.causes if c.key == key), None)

    @property
    def liveness(self) -> dict[str, str]:
        """Liveness signal name -> the service it vouches for."""
        return {s.liveness: s.name for s in self.services if s.liveness}

    def liveness_for(self, signal_name: str) -> str:
        """The liveness signal of the service a catalog signal belongs to."""
        signal = self.signal(signal_name)
        if signal is None:
            raise KeyError(signal_name)
        service = next(s for s in self.services if s.name == signal.service)
        assert service.liveness is not None  # validation requires it for signal owners
        return service.liveness

    def absorbing_cause(self, signal_name: str) -> CauseSpec | None:
        """The dependency cause that files this symptom under itself, if any."""
        return next((c for c in self.causes if signal_name in c.absorbs), None)

    @property
    def log_selectors(self) -> dict[str, str]:
        """Service -> LogQL selector, for services whose logs come from Loki."""
        return {s.name: s.logs for s in self.services if s.logs}

    @property
    def remediation_targets(self) -> dict[str, str]:
        """Service -> admin API base URL, for services Aegis may act on."""
        return {s.name: s.admin_url for s in self.services if s.admin_url}

    @property
    def kubernetes_targets(self) -> dict[str, KubernetesSpec]:
        """Service -> its Deployment, for services Aegis may act on through Kubernetes."""
        return {s.name: s.kubernetes for s in self.services if s.kubernetes}

    @property
    def faults_by_target(self) -> dict[str, frozenset[str]]:
        return {s.name: frozenset(s.faults) for s in self.services if s.admin_url}

    @property
    def snapshot_queries(self) -> dict[str, str]:
        if self.metrics is not None:
            return dict(self.metrics)
        live = set(self.liveness)
        return {s.name: s.query for s in self.signals if s.name not in live}

    @property
    def snapshot_sources(self) -> dict[str, Source]:
        """Snapshot query name -> its source; explicit `metrics` are always PromQL."""
        if self.metrics is not None:
            return {}
        signals = {s.name: s for s in self.signals}
        return {name: signals[name].source for name in self.snapshot_queries}

    def diagnosis(self, root: str, fired: set[str] | frozenset[str]) -> Diagnosis:
        """How to explain and fix an incident with this root, given the signals that fired.

        A signal that fired for its own cause refines the runbook and the fault (latency
        rather than errors, say); catalog order decides between several. Signals absorbed
        from another service's symptoms do not: the dependency's own fix applies.
        """
        cause = self.cause(root)
        if cause is None:
            return Diagnosis(
                hypothesis=f"No catalog entry explains {root!r}; investigate the evidence by hand.",
                confidence="low",
                runbook=None,
                target=None,
                reason="",
                next_checks=GENERIC_NEXT_CHECKS,
            )
        own = [s for s in self.signals if s.name in fired and s.cause == root]
        runbook = next((s.runbook for s in own if s.runbook), cause.runbook)
        if cause.action != "clear_fault":
            return Diagnosis(
                hypothesis=cause.hypothesis,
                confidence=cause.confidence,
                runbook=runbook,
                target=cause.target,
                action=cause.action,
                replicas=cause.replicas,
                reason=cause.reason or _deployment_reason(cause),
                next_checks=cause.next_checks,
            )
        fault = next((s.fault for s in own if s.fault), cause.fault)
        target = cause.target if fault else None
        return Diagnosis(
            hypothesis=cause.hypothesis,
            confidence=cause.confidence,
            runbook=runbook,
            target=target,
            fault=fault if target else None,
            reason=(
                cause.reason
                or f"Clear the {fault} fault on {target} after an operator confirms the evidence."
            )
            if target
            else "",
            next_checks=cause.next_checks,
        )


class Diagnosis(BaseModel):
    hypothesis: str
    confidence: str
    runbook: str | None
    target: str | None
    action: str = "clear_fault"
    fault: str | None = None
    replicas: int | None = None
    reason: str
    next_checks: tuple[str, ...]


def _is_name(value: str) -> bool:
    return re.fullmatch(NAME, value) is not None


def _is_selector(value: str) -> bool:
    """A LogQL log query: a stream selector, optionally followed by line filters."""
    stripped = value.strip()
    return stripped.startswith("{") and "}" in stripped and "\n" not in stripped


def _is_http_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return False
    return parts.scheme in {"http", "https"} and bool(parts.hostname)


def _deployment_reason(cause: CauseSpec) -> str:
    what = {
        "restart_deployment": "Restart the pods of",
        "scale_deployment": f"Scale to {cause.replicas} replicas",
        "rollback_deployment": "Roll back to the previous revision of",
    }[cause.action]
    return f"{what} the {cause.target} deployment after an operator confirms the evidence."


def _action_problems(cause: CauseSpec, services: dict[str, ServiceSpec]) -> list[str]:
    owner = f"cause {cause.key!r}"
    if cause.action == "clear_fault":
        return [f"{owner}: replicas only applies to scale_deployment"] if cause.replicas is not None else []
    problems = []
    if cause.fault is not None:
        problems.append(f"{owner}: {cause.action} takes no fault")
    if cause.target is None:
        problems.append(f"{owner}: {cause.action} needs a target service")
    elif cause.target in services and services[cause.target].kubernetes is None:
        problems.append(f"{owner}: {cause.action} needs target {cause.target!r} to have a kubernetes entry")
    if cause.action == "scale_deployment" and cause.replicas is None:
        problems.append(f"{owner}: scale_deployment needs replicas")
    if cause.action != "scale_deployment" and cause.replicas is not None:
        problems.append(f"{owner}: replicas only applies to scale_deployment")
    return problems


def _fault_problems(
    owner: str, fault: str, target: str | None, services: dict[str, ServiceSpec]
) -> list[str]:
    if target is None:
        return [f"{owner}: fault {fault!r} needs the cause to name a target service"]
    service = services.get(target)
    if service is not None and fault not in service.faults:
        return [
            f"{owner}: fault {fault!r} is not one of {target}'s faults {sorted(service.faults)}"
        ]
    return []


def load_catalog(path: str, slo_target: float = SLO_TARGET) -> Catalog:
    """Read and validate a TOML catalog; CatalogError explains everything wrong with it."""
    try:
        with open(path, "rb") as handle:
            raw = tomllib.load(handle)
    except OSError as exc:
        raise CatalogError(f"cannot read {path}: {exc.strerror or exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise CatalogError(f"{path} is not valid TOML: {exc}") from exc
    try:
        burn_signals = SLOSpec.model_validate(raw.get("slo")).burn_signals(slo_target)
    except ValidationError:  # no SLO, or a broken one, which the whole catalog's check reports
        burn_signals = ()
    if isinstance(raw.get("signals"), list):
        raw["signals"] += burn_signals
    try:
        return Catalog.model_validate(raw)
    except ValidationError as exc:
        raise CatalogError(f"{path}: {_describe(exc)}") from exc


def _describe(exc: ValidationError) -> str:
    parts = []
    for error in exc.errors(include_url=False):
        location = ".".join(str(item) for item in error["loc"])
        message = error["msg"].removeprefix("Value error, ")
        parts.append(f"{location}: {message}" if location else message)
    return "; ".join(parts)


# ─── The bundled demo ─────────────────────────────────────────────────────────

DEMO_NEXT_CHECKS = (
    "Confirm the error rate and p95 latency return below threshold",
    "Watch the incident for two healthy polling cycles",
)


def demo_catalog(
    checkout_url: str = "http://localhost:8080",
    inventory_url: str = "http://localhost:8081",
    *,
    slo_target: float = SLO_TARGET,
    slo_burn_window: str = SLO_BURN_WINDOW,
    slo_burn_threshold: float = SLO_BURN_THRESHOLD,
) -> Catalog:
    """The checkout/inventory demo, as a catalog."""
    slo_burn = build_slo_burn_rate(slo_target, slo_burn_window)
    slo = SLOSpec(
        name="checkout availability",
        requests_query=CHECKOUT_REQUESTS,
        errors_query=CHECKOUT_ERRORS,
        service="checkout",
        cause="service:checkout",
    )
    return Catalog(
        services=(
            ServiceSpec(
                name="checkout",
                admin_url=checkout_url,
                faults=("latency", "errors", "cpu"),
                liveness="checkout_down",
            ),
            ServiceSpec(
                name="inventory",
                admin_url=inventory_url,
                faults=("latency", "errors", "dependency"),
            ),
        ),
        signals=(
            SignalSpec(
                name="checkout_error_rate",
                title="Checkout error rate is elevated",
                severity=Severity.HIGH,
                query=CHECKOUT_ERROR_RATE,
                threshold=0.15,
                service="checkout",
                cause="service:checkout",
                runbook="checkout-high-error-rate",
                fault="errors",
            ),
            SignalSpec(
                name="checkout_slo_burn",
                title="Checkout is burning its availability error budget too fast",
                severity=Severity.HIGH,
                query=slo_burn,
                threshold=slo_burn_threshold,
                service="checkout",
                cause="service:checkout",
            ),
            SignalSpec(
                name="checkout_p95_latency",
                title="Checkout p95 latency is elevated",
                severity=Severity.MEDIUM,
                query=CHECKOUT_P95_LATENCY,
                threshold=0.75,
                service="checkout",
                cause="service:checkout",
                # Errors outrank latency (catalog order), but a latency-only incident must
                # clear the latency fault: clearing "errors" would leave it running and the
                # fix could never verify.
                runbook="high-latency",
                fault="latency",
            ),
            SignalSpec(
                name="inventory_dependency_errors",
                title="Checkout is receiving inventory dependency failures",
                severity=Severity.HIGH,
                query=INVENTORY_DEPENDENCY_ERRORS,
                threshold=DEPENDENCY_ERROR_THRESHOLD,
                # Checkout reports the failed calls, so checkout's liveness vouches for it.
                service="checkout",
                cause="dependency:inventory",
            ),
            SignalSpec(
                name="checkout_cpu_burn",
                title="Checkout CPU stress is active",
                severity=Severity.MEDIUM,
                query=CHECKOUT_CPU_BURN,
                threshold=0.5,
                service="checkout",
                cause="service:checkout:cpu",
            ),
            SignalSpec(
                name="checkout_down",
                title="Checkout is not answering metric scrapes",
                severity=Severity.HIGH,
                query=CHECKOUT_DOWN,
                threshold=0.5,
                service="checkout",
                cause="service:checkout",
            ),
            *slo.burn_signals(slo_target),
        ),
        causes=(
            CauseSpec(
                key="service:checkout",
                hypothesis=(
                    "Checkout is unhealthy; the available telemetry points to an application-level "
                    "fault that needs confirmation before broader action."
                ),
                confidence="medium",
                runbook="checkout-high-error-rate",
                target="checkout",
                fault="errors",
                reason="Clear the known demo fault only after an operator confirms the evidence.",
                next_checks=DEMO_NEXT_CHECKS,
            ),
            CauseSpec(
                key="service:checkout:cpu",
                hypothesis="Synthetic CPU stress is active on checkout and is consuming worker capacity.",
                confidence="high",
                runbook="checkout-cpu-stress",
                target="checkout",
                fault="cpu",
                reason="Clear the bounded chaos fault after human approval.",
                next_checks=DEMO_NEXT_CHECKS,
            ),
            CauseSpec(
                key="dependency:inventory",
                hypothesis=(
                    "Inventory is failing or timing out, causing checkout errors through its "
                    "upstream dependency boundary."
                ),
                confidence="high",
                runbook="inventory-dependency-failure",
                target="inventory",
                fault="dependency",
                reason=(
                    "The known-safe action clears the injected inventory dependency fault; "
                    "it does not grant arbitrary command execution."
                ),
                next_checks=DEMO_NEXT_CHECKS,
                absorbs=(
                    "checkout_error_rate",
                    "checkout_slo_burn",
                    "checkout_p95_latency",
                    *(alert.name for alert in BURN_ALERTS),
                ),
                via="inventory_dependency_errors",
            ),
        ),
        metrics={**SNAPSHOT_QUERIES, "checkout_slo_burn_rate": slo_burn},
        slo=slo,
    )


# The demo with its default URLs and SLO, for code that has no Settings to hand.
DEFAULT_CATALOG = demo_catalog()
