"""Safe remediation executor with bounded action surface."""

from __future__ import annotations

import hashlib
import json
import logging
import math
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import partial
from typing import TYPE_CHECKING, Any, ClassVar

import httpx

from aegis.auth import bearer_header
from aegis.catalog import DEFAULT_CATALOG
from aegis.errors import error_summary
from aegis.kubernetes import KubernetesClient, KubernetesRefusedError
from aegis.models import (
    ALERTMANAGER_ROOT_PREFIX,
    BLIND_ROOT,
    KUBERNETES_ACTIONS,
    ExecutionState,
    RemediationAction,
    VerificationState,
    recommendation_revision,
)
from aegis.notifications import EVENT_ESCALATED
from aegis.storage import Store, utc_now
from aegis.telemetry import query_source

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    from aegis.catalog import Catalog, KubernetesSpec
    from aegis.kubernetes import KubernetesScope
    from aegis.notifications import WebhookNotifier
    from aegis.settings import Settings
    from aegis.telemetry import Telemetry

logger = logging.getLogger(__name__)

# Connecting fails faster than the read/write/pool timeout (AEGIS_REMEDIATION_TIMEOUT_SECONDS).
ADMIN_CONNECT_TIMEOUT_SECONDS = 2.0
BACKOFF_CAP_SECONDS = 10.0
SHUTDOWN_JOIN_SECONDS = 15.0
MAY_HAVE_APPLIED = "may have been applied"


def no_remediation_reason(incident: dict[str, Any], catalog: Catalog = DEFAULT_CATALOG) -> str | None:
    """Why no automated fix may be offered or run for this incident, or None when one may.

    Clearing a fault or scaling a service cannot help when Aegis itself is blind, or when
    the service is not answering at all: the admin call would fail or, worse, look like it
    fixed something. Those incidents are for an operator.
    """
    if incident["root_cause_key"] == BLIND_ROOT:
        return "Aegis cannot read its telemetry; there is no remediation to run, restore the telemetry first"
    if incident["root_cause_key"].startswith(ALERTMANAGER_ROOT_PREFIX):
        return "This incident comes from an Alertmanager alert; Aegis has no automated fix for it, an operator must act"
    latest = incident["data"].get("latest_evidence")
    rule = latest.get("rule") if isinstance(latest, dict) else None
    service = catalog.liveness.get(rule) if isinstance(rule, str) else None
    if service:
        return (
            f"{service.capitalize()} is not answering metric scrapes; its admin API cannot be "
            "relied on, an operator must restore it"
        )
    return None


class RemediationError(ValueError):
    """Raised when remediation validation or execution fails."""

    status_code: ClassVar[int] = 409
    retry_after: int | None = None

    def __init__(self, message: str, **detail: Any):
        super().__init__(message)
        self.detail = detail


class RemediationRateLimitError(RemediationError):
    """The target has had its share of executions for the current window."""

    status_code = 429

    def __init__(self, message: str, retry_after: int, **detail: Any):
        super().__init__(message, **detail)
        self.retry_after = retry_after


class RemediationActionError(RemediationError):
    """The service's admin API did not accept the action: nothing is known to be fixed."""

    status_code = 502


@dataclass(frozen=True)
class _Call:
    """One approved action, ready to send: what to show for it and how to make it."""

    path: str  # shown in events and the audit trail
    url: str  # shown in a dry run
    payload: dict[str, Any]
    send: Callable[[], dict[str, Any]]


@dataclass
class _Send:
    """What the admin calls for one execution did."""

    result: dict[str, Any] | None = None
    attempts: int = 0
    errors: list[dict[str, Any]] = field(default_factory=list)
    maybe_applied: bool = False


class RemediationExecutor:
    """Small, explicit action surface: no shell, Docker socket, or arbitrary URLs.

    Targets, their admin URLs and the faults each may clear come from the service
    catalog; the class-level allowlists describe the bundled demo.

    Both actions are declarative on the service ("clear this fault", "scale to N"), so
    repeating one is harmless. Even so each approval executes at most once: it has an
    idempotency key, recorded before the call, and an attempt whose outcome is unknown
    is only repeated after the triggering signal shows that it did not take effect.
    """

    ALLOWED_FAULTS_BY_TARGET: ClassVar[dict[str, frozenset[str]]] = DEFAULT_CATALOG.faults_by_target

    def __init__(
        self,
        settings: Settings,
        store: Store,
        *,
        telemetry: Telemetry | None = None,
        audit: Callable[[str, dict[str, Any]], None] | None = None,
        notifier: WebhookNotifier | None = None,
        kubernetes: KubernetesClient | None = None,
    ):
        self.settings = settings
        self.store = store
        self.telemetry = telemetry
        self._audit = audit
        self.notifier = notifier
        self.catalog = settings.catalog
        self.targets = self.catalog.remediation_targets
        self.faults_by_target = self.catalog.faults_by_target
        self.kubernetes_scope = settings.kubernetes_scope
        self.kubernetes = kubernetes or (KubernetesClient(self.kubernetes_scope) if self.kubernetes_scope else None)
        self._stop = threading.Event()
        self._workers: set[threading.Thread] = set()
        self._workers_lock = threading.Lock()
        self._client = httpx.Client(
            timeout=httpx.Timeout(
                float(settings.remediation_timeout_seconds), connect=ADMIN_CONNECT_TIMEOUT_SECONDS
            )
        )

    @staticmethod
    def idempotency_key(incident_id: str, approval: dict[str, Any]) -> str:
        """Identify one approved action: the same approval always yields the same key."""
        identity = json.dumps(
            {
                "incident": incident_id,
                "approved_at": approval.get("approved_at"),
                "recommendation": approval.get("recommendation"),
            },
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(identity.encode()).hexdigest()[:32]

    def execute(
        self, incident_id: str, approver: str, reviewed_revision: str | None = None
    ) -> dict[str, Any]:
        """
        Execute an approved remediation action, at most once per approval.

        Args:
            incident_id: The incident to remediate.
            approver: The human approver's identifier.
            reviewed_revision: The recommendation revision the caller was shown, if it sent one;
                anything but the approved action is refused.

        Returns:
            Execution result dictionary. `status` is "executed", "already_executed"
            (this approval ran before; nothing was called) or "dry_run".

        Raises:
            RemediationError: If validation, a guardrail, or execution fails.
                RemediationActionError means the action itself did not go through.
        """
        try:
            result = self._execute(incident_id, approver, reviewed_revision)
        except RemediationError as exc:
            kind = "execute_failed" if isinstance(exc, RemediationActionError) else "execute_refused"
            self._record(kind, incident_id=incident_id, approver=approver, reason=str(exc), **exc.detail)
            raise
        kind = {"executed": "execute", "already_executed": "execute_replayed", "dry_run": "execute_dry_run"}[
            result["status"]
        ]
        detail = {
            "incident_id": incident_id,
            "approver": approver,
            "action": result["action"],
            "target": result["target"],
        }
        detail.update({k: result[k] for k in ("idempotency_key", "attempts") if result.get(k) is not None})
        self._record(kind, **detail)
        return result

    def _record(self, kind: str, **detail: Any) -> None:
        """Write an audit entry; "action" is the entry's own kind there, so the fix is renamed."""
        if self._audit:
            if "action" in detail:
                detail["remediation_action"] = detail.pop("action")
            self._audit(kind, detail)

    @staticmethod
    def _approved_action(incident: dict[str, Any]) -> tuple[dict[str, Any], Any]:
        """The approval and the exact proposal the operator approved."""
        approval = incident["data"].get("approval") or {}
        return approval, approval.get("recommendation") or incident["data"].get("recommendation")

    def _execute(self, incident_id: str, approver: str, reviewed_revision: str | None) -> dict[str, Any]:
        incident = self.store.get_incident(incident_id)
        if not incident:
            raise RemediationError("Incident not found")

        approval, recommendation = self._approved_action(incident)
        key = self.idempotency_key(incident_id, {**approval, "recommendation": recommendation})
        if incident["status"] != "approved":
            replay = self._replay(incident, key)
            if replay:
                return replay
            if incident["status"] == "executing":
                raise RemediationError("Remediation is already executing")
            raise RemediationError("Remediation requires an approved recommendation")
        if reviewed_revision is not None and reviewed_revision != recommendation_revision(recommendation):
            raise RemediationError("The approved action is not the one you reviewed; review it again")

        if reason := no_remediation_reason(incident, self.catalog):
            raise RemediationError(reason)
        action, target = self.ensure_permitted(recommendation)

        if action in KUBERNETES_ACTIONS:
            call = self._kubernetes_call(action, target, recommendation["parameters"], key)
        else:
            call = self._admin_call(action, target, recommendation["parameters"])

        if self.settings.remediation_dry_run:
            self.store.add_event(
                incident_id,
                "remediation_dry_run",
                f"Dry run: would {action} on {target} via {call.path}; nothing was changed",
                {"action": action, "target": target, "approver": approver, "payload": call.payload},
            )
            return {
                "status": "dry_run",
                "incident_id": incident_id,
                "action": action,
                "target": target,
                "result": {"endpoint": call.url, "payload": call.payload},
            }

        # Claim the incident atomically so concurrent calls cannot both fire the action, and only
        # while it still carries the approval read above: that is the action about to run.
        if not self.store.merge_incident(
            incident_id,
            status="executing",
            only_if_status={"approved"},
            only_if=lambda current: self._approved_action(current) == (approval, recommendation),
        ):
            raise RemediationError("Remediation is already executing or no longer approved")
        try:
            return self._run(incident, key, action, target, call, approver)
        except RemediationError:
            self.store.release_execution(incident_id)
            raise

    def _replay(self, incident: dict[str, Any], key: str) -> dict[str, Any] | None:
        """The recorded result when this very approval already ran, so a repeat is harmless."""
        remediation = incident["data"].get("remediation")
        if incident["status"] not in {"open", "resolved", "closed"} or not isinstance(remediation, dict):
            return None
        if remediation.get("idempotency_key") != key:
            return None
        return {
            "status": "already_executed",
            "incident_id": incident["id"],
            "action": remediation["action"],
            "target": remediation["target"],
            "result": remediation.get("result", {}),
            "idempotency_key": key,
            "attempts": remediation.get("attempts"),
            "verification": (remediation.get("verification") or {}).get("state"),
        }

    def _run(
        self,
        incident: dict[str, Any],
        key: str,
        action: str,
        target: str,
        call: _Call,
        approver: str,
    ) -> dict[str, Any]:
        """Claim the key, call the service, and record the outcome. Runs with the incident "executing"."""
        incident_id = incident["id"]
        previous = self.store.get_execution(key)
        if previous and previous["state"] == ExecutionState.UNKNOWN:
            applied = self._previous_attempt_applied(incident)
            if applied is None:
                raise RemediationError(
                    "A previous attempt may have been applied and Aegis cannot check the signal "
                    "right now; retry once Prometheus is reachable",
                    action=action,
                    target=target,
                    idempotency_key=key,
                )
            if applied:
                return self._adopt(incident, key, previous, action, target, approver)
            self.store.finish_execution(
                key,
                ExecutionState.FAILED,
                previous["attempts"],
                {"error": "the signal is still firing, so the unknown attempt had no effect"},
            )

        outcome, row = self.store.claim_execution(
            key,
            incident_id,
            action,
            target,
            call.payload,
            approver,
            max_per_window=self.settings.remediation_max_per_window,
            window_seconds=self.settings.remediation_window_seconds,
        )
        detail = {"action": action, "target": target, "idempotency_key": key}
        if outcome == "target_busy":
            raise RemediationError(
                f"Another remediation is already running on {target}", **detail
            )
        if outcome == "rate_limited":
            retry_after = self._retry_after(row["started_at"])
            raise RemediationRateLimitError(
                f"Remediation limit reached: {self.settings.remediation_max_per_window} "
                f"executions on {target} per {self.settings.remediation_window_seconds}s; "
                f"retry in {retry_after}s",
                retry_after,
                **detail,
            )
        if outcome == "existing":
            raise RemediationError(
                "This approval is already executing" if row["state"] == ExecutionState.IN_FLIGHT
                else "This approval was already executed; it will not be repeated",
                **detail,
            )

        try:
            sent = self._send(call)
        except Exception:
            # Whatever happened, the target may have seen the request: keep the target
            # reconcilable instead of leaving the incident or the execution stuck.
            self.store.finish_execution(key, ExecutionState.UNKNOWN, 0, {"error": "unexpected error"})
            self.store.release_execution(incident_id)
            raise
        if sent.result is None:
            self._fail(incident_id, key, action, target, approver, sent)
        return self._succeed(incident_id, key, action, target, approver, sent)

    def _admin_call(self, action: str, target: str, parameters: dict[str, Any]) -> _Call:
        """The service's admin API call for clear_fault or scale_simulation."""
        if not self.settings.service_key.strip():
            raise RemediationError(
                "AEGIS_SERVICE_KEY is required before remediation can call the service admin API"
            )
        if action == RemediationAction.CLEAR_FAULT.value:
            payload = {"fault": parameters["fault"]}
            path = "/admin/faults/clear"
        else:
            payload = {"replicas": self._replicas(parameters)}
            path = "/admin/scale"
        url = f"{self.targets[target].rstrip('/')}{path}"
        return _Call(path, url, payload, lambda: self._post_admin(url, payload))

    def _post_admin(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        response = self._client.post(url, json=payload, headers=bearer_header(self.settings.service_key))
        response.raise_for_status()
        # A 2xx means the action was applied; an unreadable body must not make it look failed.
        try:
            result = response.json()
        except ValueError:
            return {"raw": response.text[:500]}
        return result if isinstance(result, dict) else {"raw": result}

    def _kubernetes_call(self, action: str, target: str, parameters: dict[str, Any], key: str) -> _Call:
        """The Kubernetes API call for restart, scale or rollback of the target's Deployment.

        Only validated recommendations get here, so the target is a catalog service in an
        allowed namespace; the Deployment is always the catalog's, never the request's.
        """
        scope, client = self.kubernetes_scope, self.kubernetes
        assert scope is not None
        assert client is not None
        spec = scope.targets[target]
        path = client.deployment_path(spec)
        payload: dict[str, Any]
        send: Callable[[], dict[str, Any]]
        if action == RemediationAction.RESTART_DEPLOYMENT.value:
            restarted_at = utc_now()
            payload = {"restarted_at": restarted_at}
            send = partial(client.restart, spec, restarted_at)
        elif action == RemediationAction.SCALE_DEPLOYMENT.value:
            replicas = self._replicas(
                parameters, scope.min_replicas, scope.max_replicas, "Deployment scale", default=None
            )
            payload = {"replicas": replicas}
            path += "/scale"
            send = partial(client.scale, spec, replicas)
        else:
            payload = {"rollback_key": key}
            send = partial(client.rollback, spec, key)
        return _Call(path, f"{self.settings.kubernetes_api_url.rstrip('/')}{path}", payload, send)

    def _send(self, call: _Call) -> _Send:
        """Make the call, retrying failures that cannot have changed anything or are safe to repeat."""
        sent = _Send()
        for attempt in range(1, self.settings.remediation_max_attempts + 1):
            sent.attempts = attempt
            try:
                result = call.send()
            except (httpx.HTTPError, httpx.InvalidURL, KubernetesRefusedError) as exc:
                outcome = self._failure_outcome(exc)
                logger.warning("Remediation request %s failed (attempt %d): %s", call.url, attempt, exc)
                sent.errors.append({"attempt": attempt, "error": error_summary(exc), "outcome": outcome})
                sent.maybe_applied = sent.maybe_applied or MAY_HAVE_APPLIED in outcome
                if not self._retryable(exc) or attempt == self.settings.remediation_max_attempts:
                    break
                backoff = min(
                    BACKOFF_CAP_SECONDS,
                    self.settings.remediation_backoff_ms / 1000 * 2 ** (attempt - 1),
                )
                if self._stop.wait(backoff):
                    break
            else:
                sent.result = result
                break
        return sent

    def _fail(
        self, incident_id: str, key: str, action: str, target: str, approver: str, sent: _Send
    ) -> None:
        outcome = sent.errors[-1]["outcome"]
        if sent.maybe_applied and MAY_HAVE_APPLIED not in outcome:
            outcome = f"{outcome}; an earlier attempt {MAY_HAVE_APPLIED}"
        state = ExecutionState.UNKNOWN if sent.maybe_applied else ExecutionState.FAILED
        detail = {
            "action": action,
            "target": target,
            "idempotency_key": key,
            "attempts": sent.attempts,
            "outcome": outcome,
        }
        self.store.finish_execution(key, state, sent.attempts, {**detail, "errors": sent.errors})
        plural = "" if sent.attempts == 1 else "s"
        summary = f"({outcome}) after {sent.attempts} attempt{plural}: {sent.errors[-1]['error']}"
        self.store.add_event(
            incident_id,
            "remediation_failed",
            f"Remediation {action} on {target} failed {summary}",
            {**detail, "approver": approver, "errors": sent.errors},
        )
        raise RemediationActionError(f"Remediation request failed {summary}", **detail)

    def _succeed(
        self, incident_id: str, key: str, action: str, target: str, approver: str, sent: _Send
    ) -> dict[str, Any]:
        assert sent.result is not None
        result = sent.result
        remediation = {
            "action": action,
            "target": target,
            "approver": approver,
            "at": utc_now(),
            "result": result,
            "idempotency_key": key,
            "attempts": sent.attempts,
        }
        verifying = self._verification_enabled()
        if verifying:
            remediation["verification"] = {
                "state": VerificationState.VERIFYING.value,
                "started_at": utc_now(),
                "window_seconds": self.settings.remediation_verify_seconds,
            }
        self._complete(incident_id, key, remediation)
        self.store.add_event(
            incident_id,
            "remediation_executed",
            f"Approved remediation executed by {approver}: {action} on {target}",
            remediation,
        )
        if verifying:
            self._spawn_verification(incident_id)
        return {
            "status": "executed",
            "incident_id": incident_id,
            "action": action,
            "target": target,
            "result": result,
            "idempotency_key": key,
            "attempts": sent.attempts,
            "verification": VerificationState.VERIFYING.value if verifying else None,
        }

    def _complete(self, incident_id: str, key: str, remediation: dict[str, Any]) -> None:
        """Record the success on the key first, so a crash before the incident write is recoverable."""
        self.store.finish_execution(key, ExecutionState.SUCCEEDED, remediation["attempts"], remediation)
        # Merge rather than write back a snapshot: signals that arrived during the HTTP
        # call appended evidence that a stale write would erase.
        self.store.merge_incident(
            incident_id, {"remediation": remediation}, status="open", only_if_status={"executing"}
        )

    def _adopt(
        self,
        incident: dict[str, Any],
        key: str,
        previous: dict[str, Any],
        action: str,
        target: str,
        approver: str,
    ) -> dict[str, Any]:
        """Treat an interrupted attempt as applied because the signal it targets has cleared."""
        incident_id = incident["id"]
        result = {"inferred": "an interrupted attempt had applied the action: its signal is clear"}
        remediation = {
            "action": action,
            "target": target,
            "approver": approver,
            "at": utc_now(),
            "result": result,
            "idempotency_key": key,
            "attempts": previous["attempts"],
        }
        self._complete(incident_id, key, remediation)
        self.store.add_event(
            incident_id,
            "remediation_executed",
            f"Interrupted remediation {action} on {target} confirmed applied: its signal is clear",
            remediation,
        )
        return {
            "status": "already_executed",
            "incident_id": incident_id,
            "action": action,
            "target": target,
            "result": result,
            "idempotency_key": key,
            "attempts": previous["attempts"],
        }

    def _verification_enabled(self) -> bool:
        return self.telemetry is not None and self.settings.remediation_verify_seconds > 0

    def _spawn_verification(self, incident_id: str) -> None:
        """Verify in a background thread that `close()` can wait for."""

        def work() -> None:
            try:
                self.verify(incident_id)
            except Exception:
                # Left "verifying" on purpose: it is picked up again at the next start.
                logger.exception("Verification of %s failed", incident_id)
            finally:
                with self._workers_lock:
                    self._workers.discard(threading.current_thread())

        worker = threading.Thread(target=work, name=f"verify-{incident_id}", daemon=True)
        with self._workers_lock:
            self._workers.add(worker)
        worker.start()

    def resume_verifications(self, stale_before: str | None = None) -> None:
        """Verify again the remediations that a restart interrupted. Call once at startup.

        With replicas sharing the database, pass `stale_before`: only verifications that began
        before it (and so have outlived their window) are resumed, the others still run on the
        replica that started them.
        """
        if not self._verification_enabled():
            return
        for incident in self.store.list_incidents(limit=1000):
            remediation = incident["data"].get("remediation")
            verification = remediation.get("verification") if isinstance(remediation, dict) else None
            if not isinstance(verification, dict) or verification.get("state") != VerificationState.VERIFYING:
                continue
            if stale_before is not None and str(verification.get("started_at", "")) >= stale_before:
                continue
            self._spawn_verification(incident["id"])

    def verify(self, incident_id: str) -> str:
        """Re-check the signals behind an incident after its remediation succeeded.

        Polls every AEGIS_REMEDIATION_VERIFY_INTERVAL seconds for up to
        AEGIS_REMEDIATION_VERIFY_SECONDS. The remediation is "verified" once every signal
        has been below its threshold for AEGIS_RESOLUTION_CYCLES consecutive checks. If
        the window ends first, the action worked but the problem persists ("failed") or
        could not be checked ("unverified"), and the incident is escalated.

        Returns:
            The outcome, or "verifying" when shutdown interrupted it.
        """
        incident = self.store.get_incident(incident_id)
        remediation = (incident or {}).get("data", {}).get("remediation")
        if not isinstance(remediation, dict):
            raise RemediationError("Incident has no remediation to verify")
        key = remediation.get("idempotency_key")
        needed = self.settings.resolution_cycles
        interval = self.settings.remediation_verify_interval
        polls = max(needed, self.settings.remediation_verify_seconds // interval + 1)
        streak = 0
        verdict: bool | None = None
        readings: list[dict[str, Any]] = []
        for poll in range(polls):
            current = self.store.get_incident(incident_id)
            if current is None:
                raise RemediationError("Incident not found")
            readings = self._signal_readings(current)
            verdict = self._signals_clear(readings)
            streak = streak + 1 if verdict else 0
            if streak >= needed:
                return self._conclude(current, key, VerificationState.VERIFIED, readings)
            if poll < polls - 1 and self._stop.wait(interval):
                return VerificationState.VERIFYING.value
        state = VerificationState.FAILED if verdict is False else VerificationState.UNVERIFIED
        latest = self.store.get_incident(incident_id)
        if latest is None:
            raise RemediationError("Incident not found")
        return self._conclude(latest, key, state, readings)

    def _conclude(
        self,
        incident: dict[str, Any],
        key: str | None,
        state: VerificationState,
        readings: list[dict[str, Any]],
    ) -> str:
        """Record a verification outcome, and escalate when the problem is not fixed."""
        incident_id = incident["id"]
        remediation = incident["data"].get("remediation") or {}
        if remediation.get("idempotency_key") != key:
            return state.value  # a newer execution owns the record now
        rules = [reading["rule"] for reading in readings]
        verification = {
            **remediation.get("verification", {}),
            "state": state.value,
            "finished_at": utc_now(),
            "readings": readings,
        }
        detail = {"incident_id": incident_id, "idempotency_key": key, "rules": rules}
        if state is VerificationState.VERIFIED:
            self.store.merge_incident(incident_id, {"remediation": {**remediation, "verification": verification}})
            self.store.add_event(
                incident_id,
                "remediation_verified",
                f"Remediation verified: {', '.join(rules)} back under threshold",
                {**detail, "readings": readings},
            )
            self._record("remediation_verified", **detail)
            return state.value

        verification["escalated"] = True
        previous_severity = incident["severity"]
        if incident["status"] not in {"resolved", "closed"}:
            self.store.update_incident(incident_id, severity="critical")
        self.store.merge_incident(incident_id, {"remediation": {**remediation, "verification": verification}})
        window = self.settings.remediation_verify_seconds
        problem = (
            f"the signal is still firing ({', '.join(rules)})"
            if state is VerificationState.FAILED
            else "Aegis could not read the signal"
        )
        self.store.add_event(
            incident_id,
            "remediation_escalated",
            f"Remediation action succeeded but it is not confirmed fixed: {problem} after "
            f"{window}s of checks. Escalated for an operator to take over.",
            {**detail, "state": state.value, "previous_severity": previous_severity, "readings": readings},
        )
        self._record(
            "remediation_escalated", **detail, state=state.value, previous_severity=previous_severity
        )
        self._notify(
            EVENT_ESCALATED,
            self.store.get_incident(incident_id) or incident,
            verification=state.value,
            rules=rules,
        )
        return state.value

    def _notify(self, event: str, incident: dict[str, Any], **extra: Any) -> None:
        """Queue a notification; a notifier failure must never break verification."""
        if self.notifier is None:
            return
        try:
            self.notifier.notify(event, incident, **extra)
        except Exception:
            logger.exception("Queueing %s notification for %s failed", event, incident.get("id"))

    def _previous_attempt_applied(self, incident: dict[str, Any]) -> bool | None:
        """Whether an attempt of unknown outcome took effect: True, False, or None if unknowable."""
        if self.telemetry is None:
            return None
        return self._signals_clear(self._signal_readings(incident))

    def _signal_readings(self, incident: dict[str, Any]) -> list[dict[str, Any]]:
        """Re-read every alert rule that fired for the incident.

        Burn-rate alerts keep firing until their window has passed, long after a fix worked, so
        the live signals of the same cause are read instead where there are any.
        """
        assert self.telemetry is not None
        rules = {rule.name: rule for rule in self.catalog.rules()}
        data = incident["data"]
        entries = [*data.get("evidence", []), data.get("latest_evidence")]
        names = dict.fromkeys(
            entry["rule"]
            for entry in entries
            if isinstance(entry, dict) and entry.get("rule") in rules
        )
        burn_alerts = self.catalog.burn_alerts
        live = [name for name in names if name not in burn_alerts] or [
            name
            for name, rule in rules.items()
            if name not in burn_alerts and rule.root_cause_key == incident["root_cause_key"]
        ]
        readings: list[dict[str, Any]] = []
        # Per liveness signal: whether its service answers scrapes, read at most once.
        quiet: dict[str, bool] = {}
        for name in (live if live and names else names):
            rule = rules[name]
            result = query_source(self.telemetry, rule.source, rule.query)
            value = result.get("value")
            clear: bool | None
            if result.get("error"):
                clear = None
            elif value is None:
                # Same meaning as in detection: an empty result is quiet only while the
                # service still answers scrapes; otherwise it is missing data, which proves
                # nothing.
                liveness = self.catalog.liveness_for(name)
                if liveness not in quiet:
                    quiet[liveness] = self._answers_scrapes(rules[liveness])
                clear = True if quiet[liveness] and name != liveness else None
            else:
                clear = not rule.fires(value)
            readings.append({"rule": name, "value": value, "threshold": rule.threshold, "clear": clear})
        return readings

    def _answers_scrapes(self, rule: Any) -> bool:
        assert self.telemetry is not None
        result = query_source(self.telemetry, rule.source, rule.query)
        value = result.get("value")
        return not result.get("error") and value is not None and not rule.fires(value)

    @staticmethod
    def _signals_clear(readings: list[dict[str, Any]]) -> bool | None:
        """True when every signal is below its threshold, False if any still fires, else None."""
        if any(reading["clear"] is False for reading in readings):
            return False
        if not readings or any(reading["clear"] is None for reading in readings):
            return None
        return True

    def _retry_after(self, oldest_started_at: str) -> int:
        """Seconds until the oldest counted execution leaves the window."""
        elapsed = (datetime.now(UTC) - datetime.fromisoformat(oldest_started_at)).total_seconds()
        return max(1, math.ceil(self.settings.remediation_window_seconds - elapsed))

    @staticmethod
    def _retryable(exc: Exception) -> bool:
        """A 4xx or malformed URL will fail again; anything else may be transient."""
        if isinstance(exc, httpx.HTTPStatusError):
            return bool(exc.response.status_code >= 500)
        return not isinstance(exc, (httpx.InvalidURL, KubernetesRefusedError))

    @staticmethod
    def _failure_outcome(exc: Exception) -> str:
        """Say whether the target may have applied a request that did not complete cleanly."""
        if isinstance(exc, httpx.HTTPStatusError):
            if exc.response.status_code < 500:
                return "rejected, not applied"
            return f"server error, {MAY_HAVE_APPLIED}"
        if isinstance(exc, KubernetesRefusedError):
            return "refused, not applied"
        if isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.InvalidURL)):
            return "not sent, not applied"
        return f"no response, {MAY_HAVE_APPLIED}"

    def ensure_permitted(self, recommendation: Any) -> tuple[str, str]:
        """Validate a recommendation and check it against the configured per-target allowlist.

        Raises:
            RemediationError: If it is invalid or not permitted by AEGIS_REMEDIATION_ALLOWED_ACTIONS.
        """
        action, target = self.validate_recommendation(
            recommendation, self.faults_by_target, self.kubernetes_scope
        )
        if (target, action) not in self.settings.remediation_allowed_actions:
            raise RemediationError(
                f"{action} on {target} is not permitted by AEGIS_REMEDIATION_ALLOWED_ACTIONS"
            )
        return action, target

    @staticmethod
    def _replicas(
        parameters: dict[str, Any],
        low: int = 1,
        high: int = 3,
        subject: str = "Simulation scale",
        default: int | None = 2,
    ) -> int:
        """Parse the replica count strictly: no booleans, no truncated fractions, within bounds."""
        raw = parameters.get("replicas", default)
        if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
            raise RemediationError(f"{subject} must be an integer")
        try:
            number = float(raw)
        except (ValueError, OverflowError) as exc:
            raise RemediationError(f"{subject} must be an integer") from exc
        if not number.is_integer():
            raise RemediationError(f"{subject} must be an integer")
        replicas = int(number)
        if not low <= replicas <= high:
            raise RemediationError(f"{subject} must be between {low} and {high}")
        return replicas

    @classmethod
    def validate_recommendation(
        cls,
        recommendation: Any,
        faults_by_target: Mapping[str, frozenset[str]] | None = None,
        kubernetes: KubernetesScope | None = None,
    ) -> tuple[str, str]:
        """
        Validate a recommendation against the allowlist.

        Args:
            recommendation: The recommendation to validate.
            faults_by_target: The catalog's targets and the faults each may clear;
                defaults to the bundled demo's.
            kubernetes: What Kubernetes remediation may touch; None while it is off,
                which refuses every Kubernetes action.

        Returns:
            Tuple of (action, target).

        Raises:
            RemediationError: If validation fails.
        """
        if not isinstance(recommendation, dict):
            raise RemediationError("Recommendation must be an object")

        allowed = cls.ALLOWED_FAULTS_BY_TARGET if faults_by_target is None else faults_by_target
        known_faults = frozenset().union(*allowed.values())
        action = recommendation.get("action")
        target = recommendation.get("target")

        # An LLM can return a list or dict here, which is unhashable for the set/dict lookups.
        if not isinstance(action, str) or action not in {a.value for a in RemediationAction}:
            raise RemediationError("Action is outside the Aegis allowlist")
        if action in KUBERNETES_ACTIONS:
            return cls._validate_kubernetes(action, target, recommendation.get("parameters"), kubernetes)
        if not isinstance(target, str) or target not in allowed:
            raise RemediationError("Target is outside the Aegis allowlist")

        parameters = recommendation.get("parameters")
        if not isinstance(parameters, dict):
            raise RemediationError("Recommendation parameters must be an object")

        if action == RemediationAction.CLEAR_FAULT.value:
            fault = parameters.get("fault")
            if not isinstance(fault, str) or fault not in known_faults:
                raise RemediationError("Fault is outside the Aegis allowlist")
            if fault not in allowed.get(target, frozenset()):
                raise RemediationError("Fault is not valid for the selected target")
        else:
            cls._replicas(parameters)

        return action, target

    @classmethod
    def _validate_kubernetes(
        cls, action: str, target: Any, parameters: Any, scope: KubernetesScope | None
    ) -> tuple[str, str]:
        """A Kubernetes action needs the feature on, a catalog target in an allowed namespace, and bounded scale."""
        if scope is None:
            raise RemediationError("Kubernetes remediation is off (AEGIS_KUBERNETES_ENABLED)")
        spec: KubernetesSpec | None = scope.targets.get(target) if isinstance(target, str) else None
        if spec is None:
            raise RemediationError("Target is outside the Kubernetes allowlist")
        if spec.namespace not in scope.namespaces:
            raise RemediationError(f"Namespace {spec.namespace} is outside AEGIS_KUBERNETES_NAMESPACES")
        if not isinstance(parameters, dict):
            raise RemediationError("Recommendation parameters must be an object")
        if action == RemediationAction.SCALE_DEPLOYMENT.value:
            cls._replicas(parameters, scope.min_replicas, scope.max_replicas, "Deployment scale", default=None)
        return action, str(target)

    def close(self) -> None:
        """Stop retrying and verifying, wait for verification threads, and close the HTTP clients."""
        self._stop.set()
        with self._workers_lock:
            workers = [*self._workers]
        for worker in workers:
            worker.join(timeout=SHUTDOWN_JOIN_SECONDS)
        self._client.close()
        if self.kubernetes is not None:
            self.kubernetes.close()
