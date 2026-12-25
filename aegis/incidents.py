"""Incident detection, correlation, and resolution engine."""

from __future__ import annotations

import logging
import math
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from aegis.agent import AgentInvestigator
from aegis.alertmanager import map_alert
from aegis.anomaly import RobustZScoreDetector
from aegis.catalog import DEFAULT_CATALOG
from aegis.errors import error_summary
from aegis.models import ALERTMANAGER_ROOT_PREFIX, BLIND_ROOT, AlertRule, Severity
from aegis.notifications import EVENT_OPENED, EVENT_RESOLVED
from aegis.slo import WINDOW_SECONDS
from aegis.storage import DATABASE_ERRORS, INTEGRITY_ERRORS, Store, utc_now
from aegis.telemetry import query_source

if TYPE_CHECKING:
    from collections.abc import Collection, Sequence

    from aegis.alertmanager import MappedAlert
    from aegis.models import AlertmanagerAlert
    from aegis.notifications import WebhookNotifier
    from aegis.settings import Settings
    from aegis.telemetry import Telemetry

logger = logging.getLogger(__name__)

SHUTDOWN_JOIN_SECONDS = 15.0

# Signals are read in parallel, so a slow Prometheus costs one round trip per cycle instead of
# one per rule; the bound keeps a large catalog from opening a flood of connections.
READ_WORKERS = 8

# Investigations (an LLM call can take a minute) run on this many threads; the rest queue, so a
# burst of incidents cannot start a thread each.
MAX_INVESTIGATIONS = 4

# How many incidents to scan for a recently resolved one to reopen.
RECENT_INCIDENT_LOOKBACK = 1000

# How often retention pruning runs; it is a bulk delete, not a per-cycle chore.
PRUNE_INTERVAL_SECONDS = 3600

# Statuses a quiet incident leaves on its own. A pending recommendation nobody approved
# expires; approved and executing incidents are an operator's committed action and never
# resolve underneath it, and investigating ones return to open or pending by themselves.
AUTO_RESOLVABLE = frozenset({"open", "recommendation_pending"})

# Fraction of the dependency threshold below which a service's symptoms stop being
# attributed to an already-open dependency incident.
ATTRIBUTION_RELEASE = 0.5


@dataclass(frozen=True)
class Reading:
    """One signal as read this cycle.

    `value` is None when nothing numeric came back. `available` says whether that
    can be trusted: False means the signal could not be read, so it must not be
    taken as healthy.
    """

    value: float | None
    available: bool
    # Unreadable for a known reason that is not a telemetry outage (its service is down),
    # so it must not count towards Aegis being blind.
    explained: bool = False

# ─── Alert Rules ──────────────────────────────────────────────────────────────

# The bundled demo's rules with the default SLO; a running engine uses rules_for(settings).
RULES = DEFAULT_CATALOG.rules()


def rules_for(settings: Settings) -> tuple[AlertRule, ...]:
    """The alert rules of the configured service catalog, in catalog order."""
    return settings.catalog.rules()


class IncidentEngine:
    """Main engine for detecting, correlating, and resolving incidents."""

    def __init__(
        self,
        settings: Settings,
        store: Store,
        telemetry: Telemetry,
        notifier: WebhookNotifier | None = None,
    ):
        self.settings = settings
        self.store = store
        self.telemetry = telemetry
        self.notifier = notifier
        self.catalog = settings.catalog
        self.rules = rules_for(settings)
        self.rules_by_name = {rule.name: rule for rule in self.rules}
        self.detector = RobustZScoreDetector()
        self.agent = AgentInvestigator(settings, store, telemetry)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # Investigations wait here for one of at most MAX_INVESTIGATIONS daemon workers, which
        # exist only while there is work, so an idle engine holds no threads.
        self._investigation_queue: deque[str] = deque()
        self._investigations: set[threading.Thread] = set()
        self._investigations_lock = threading.Lock()
        # The last database failure of the latest cycle, which the cycle itself contains.
        self.storage_error: Exception | None = None
        self._misses: dict[str, int] = {}
        self._degraded: set[str] = set()
        self._cycle_lock = threading.Lock()
        self._breaches: dict[str, int] = {}
        self._signal_states: dict[str, str] = {}
        self._blind_since: dict[str, float] = {}
        # Burn-rate alerts whose recording rules have answered since the engine started.
        self._recorded: set[str] = set()
        self._clock = time.monotonic
        self._last_prune: float | None = None

    def start(self) -> None:
        """Start the incident detection engine."""
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._on_start()
        self._thread = threading.Thread(
            target=self._run, name="aegis-incident-engine", daemon=True
        )
        self._thread.start()

    def _on_start(self) -> None:
        self._resume_interrupted_investigations()

    @property
    def is_running(self) -> bool:
        """Whether the background evaluation thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    def stop(self, timeout: float = SHUTDOWN_JOIN_SECONDS) -> None:
        """Stop the engine and wait up to `timeout` seconds for its work to finish.

        Waits for the evaluation loop and any in-flight investigations so the caller
        can close the database afterwards without those threads still writing to it.
        """
        self._stop.set()
        deadline = time.monotonic() + timeout
        # The loop goes first: it is the only thing that starts investigations.
        if self._thread:
            self._thread.join(timeout=max(0.0, deadline - time.monotonic()))
        with self._investigations_lock:
            # Queued investigations are dropped: their incidents are still "investigating", so
            # the next start resumes them.
            self._investigation_queue.clear()
            running = [*self._investigations]
        for worker in running:
            worker.join(timeout=max(0.0, deadline - time.monotonic()))
        if any(worker.is_alive() for worker in running) or (
            self._thread and self._thread.is_alive()
        ):
            logger.warning("incident engine still busy after %.0fs; shutting down anyway", timeout)

    def _resume_interrupted_investigations(self) -> None:
        """Restart investigations that a crash or restart left in "investigating".

        Their worker threads died with the process, and auto-resolution never
        touches an investigating incident, so they would otherwise stay stuck.
        """
        try:
            stuck = [
                incident["id"]
                for incident in self.store.active_incidents()
                if incident["status"] == "investigating"
            ]
        except Exception:
            logger.exception("Could not look for interrupted investigations")
            return
        for incident_id in stuck:
            self._spawn_investigation(incident_id)

    def _run(self) -> None:
        """Main engine loop; a failing cycle is logged and the next one still runs."""
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                logger.exception("Incident engine cycle failed")
            # A non-positive interval would turn a persistent failure into a busy loop.
            self._stop.wait(max(1, self.settings.poll_seconds))

    def run_once(self) -> list[dict[str, Any]]:
        """Execute one evaluation cycle of all alert rules.

        Cycles are serialised, so a manual run cannot race the background loop into
        opening the same incident twice. Each rule is isolated: a failure reading or
        recording one signal is logged and does not stop the others. A signal that
        could not be read is "unavailable", and the incidents it drives are never
        auto-resolved on the strength of a missing reading.
        """
        with self._cycle_lock:
            return self._run_cycle()

    def _run_cycle(self) -> list[dict[str, Any]]:
        fired: list[dict[str, Any]] = []
        fired_ids: set[str] = set()
        unverified: set[str] = set()
        self.storage_error = None
        readings = self._read_all()

        for rule in self.rules:
            try:
                incident = self._evaluate_rule(rule, readings, unverified)
            except Exception as exc:
                logger.exception("Evaluating rule %s failed", rule.name)
                self._note_storage_error(exc)
                self._mark(rule, "unavailable")
                unverified.add(rule.root_cause_key)
                continue
            if incident:
                fired.append(incident)
                fired_ids.add(incident["id"])

        try:
            blind = self._check_blind()
            if blind:
                fired.append(blind)
                fired_ids.add(blind["id"])
        except Exception as exc:
            logger.exception("Recording telemetry blindness failed")
            self._note_storage_error(exc)

        try:
            self._resolve_missing(fired_ids, unverified)
        except Exception as exc:
            logger.exception("Resolving quiet incidents failed")
            self._note_storage_error(exc)
        self._prune_history()
        return fired

    def _note_storage_error(self, error: Exception) -> None:
        """Keep a database failure, unlike a conflict between rows, for whoever reports health."""
        if isinstance(error, DATABASE_ERRORS) and not isinstance(error, INTEGRITY_ERRORS):
            self.storage_error = error

    @property
    def signal_states(self) -> dict[str, str]:
        """Each rule's latest state: "ok", "breaching" or "unavailable"."""
        return dict(self._signal_states)

    def _mark(self, rule: AlertRule, state: str, *, explained: bool = False) -> None:
        """Record a rule's state; only a breach is debounced, so any other state restarts the count."""
        self._signal_states[rule.name] = state
        if state != "breaching":
            self._breaches[rule.name] = 0
        if state == "unavailable" and not explained:
            self._blind_since.setdefault(rule.name, self._clock())
        else:
            self._blind_since.pop(rule.name, None)

    def _read(self, rule: AlertRule) -> Reading:
        """Read one rule's signal; a failed or non-numeric read is unavailable, never zero."""
        try:
            result = query_source(self.telemetry, rule.source, rule.query)
        except Exception:
            logger.exception("Reading rule %s failed", rule.name)
            return Reading(None, available=False)
        if result.get("error"):
            # Telemetry already warns about the cause once; per rule and cycle this is only noise.
            logger.debug("Rule %s unreadable: %s", rule.name, result["error"])
            return Reading(None, available=False)
        value = result.get("value")
        if value is None or not math.isfinite(value):
            return Reading(None, available=True)
        return Reading(float(value), available=True)

    def _read_all(self) -> dict[str, Reading]:
        """Read every signal once per cycle, so correlation and detection see the same numbers.

        An empty result has two meanings. While the signal's service answers scrapes (its
        liveness signal says so) it is a quiet service (no traffic, no error series yet),
        which is healthy. When that cannot be confirmed it is missing data, which says
        nothing about health.

        A burn-rate alert reads a recording rule that always has a value, so empty means the
        rule is not being evaluated, never that the service is quiet.
        """
        # map() yields in rule order, so the result does not depend on which read finishes first.
        with ThreadPoolExecutor(
            max_workers=max(1, min(READ_WORKERS, len(self.rules))), thread_name_prefix="aegis-read"
        ) as pool:
            readings = {
                rule.name: reading
                for rule, reading in zip(self.rules, pool.map(self._read, self.rules), strict=True)
            }
        resolved: dict[str, Reading] = {}
        for name, reading in readings.items():
            empty = reading.available and reading.value is None
            if name in self.catalog.burn_alerts:
                if reading.value is not None:
                    self._recorded.add(name)
                elif empty:
                    # Rules that were never loaded are a setup gap: the alert shows as
                    # unavailable, but the service's other signals still tell the story.
                    reading = Reading(None, available=False, explained=name not in self._recorded)
            elif empty:
                liveness_name = self.catalog.liveness_for(name)
                liveness = readings[liveness_name]
                live = liveness.value is not None and not self.rules_by_name[liveness_name].fires(
                    liveness.value
                )
                # Prometheus answered and says the service is down: its other series are gone
                # because the service is, which is the liveness incident's story and not a
                # blind spot.
                down = liveness.value is not None and not live
                if not (live and name != liveness_name):
                    reading = Reading(None, available=False, explained=down and name != liveness_name)
            resolved[name] = reading
        return resolved

    def _evaluate_rule(
        self, rule: AlertRule, readings: dict[str, Reading], unverified: set[str]
    ) -> dict[str, Any] | None:
        """Evaluate one rule; return the incident it fired or updated, if any."""
        reading = readings[rule.name]
        if not reading.available:
            self._mark(rule, "unavailable", explained=reading.explained)
            if not (reading.explained and rule.name in self.catalog.burn_alerts):
                unverified.add(rule.root_cause_key)
            return None
        value = reading.value
        # Feeding an empty reading to the detector as 0.0 would corrupt its baseline.
        anomaly = (
            self.detector.observe(rule.name, value, at=time.time(), season=rule.season)
            if value is not None
            else None
        )

        if not rule.fires(value):
            self._mark(rule, "ok")
            return None

        root = self._attribute(rule, readings, unverified)
        if root is None:
            self._mark(rule, "unavailable")
            return None
        self._mark(rule, "breaching")
        self._breaches[rule.name] = self._breaches.get(rule.name, 0) + 1

        # An open incident is refreshed on every breach; a new one needs K in a row, except from
        # a burn-rate alert, whose two windows already did the waiting.
        burn = self.catalog.burn_alerts.get(rule.name)
        if self.store.find_active_by_root(root) is None and (
            self._breaches[rule.name] < self.settings.detection_cycles
            if burn is None
            else self._already_handled(rule, WINDOW_SECONDS[burn.short])
        ):
            return None

        evidence = {
            "rule": rule.name,
            "query": rule.query,
            "value": value,
            "threshold": rule.threshold,
            # A flat baseline yields an infinite z-score, which JSON cannot represent.
            "z_score": anomaly.z_score if anomaly and anomaly.z_score is not None and math.isfinite(anomaly.z_score) else None,
            "baseline": anomaly.baseline if anomaly else None,
            "evaluated_at": utc_now(),
            "source": rule.source,
        }
        return self._record(root, rule.title, rule.severity, evidence)

    def _attribute(
        self, rule: AlertRule, readings: dict[str, Reading], unverified: set[str]
    ) -> str | None:
        """Pick the root cause a firing rule belongs to; None when it cannot be decided.

        A symptom that a dependency cause absorbs (checkout errors while inventory calls
        fail, say) is attributed to the dependency while the dependency's signal breaches.
        Once that incident is open the attribution holds until the signal falls to half
        its threshold, so a reading hovering at the threshold cannot split one fault into
        two incidents.
        """
        root = rule.root_cause_key
        cause = self.catalog.absorbing_cause(rule.name)
        if cause is None or cause.via is None:
            return root
        # A burn-rate window still holds the errors after the dependency recovers, so its open
        # incident keeps the alert.
        if rule.name in self.catalog.burn_alerts and self.store.find_active_by_root(cause.key):
            return cause.key
        dependency = readings[cause.via]
        if not dependency.available:
            # Recording under the wrong root would open a duplicate incident.
            logger.warning("Dependency check unreadable for rule %s", rule.name)
            unverified.update({root, cause.key})
            return None
        threshold = self.rules_by_name[cause.via].threshold
        level = dependency.value or 0.0
        if level > threshold or (
            level > threshold * ATTRIBUTION_RELEASE and self.store.find_active_by_root(cause.key)
        ):
            return cause.key
        return root

    def _already_handled(self, rule: AlertRule, seconds: int) -> bool:
        """Whether an incident this alert belongs to finished within its short window.

        That window still holds the incident's errors, so the alert firing is not news.
        """
        cause = self.catalog.absorbing_cause(rule.name)
        roots = {rule.root_cause_key, cause.key if cause else rule.root_cause_key}
        cutoff = datetime.now(UTC) - timedelta(seconds=seconds)
        return any(
            incident["root_cause_key"] in roots
            and incident["resolved_at"]
            and datetime.fromisoformat(incident["resolved_at"]) >= cutoff
            for incident in self.store.list_incidents(limit=RECENT_INCIDENT_LOOKBACK)
        )

    def _record(
        self,
        root: str,
        title: str,
        severity: Severity,
        evidence: dict[str, Any],
        *,
        investigate: bool = True,
    ) -> dict[str, Any]:
        """Add evidence to the root cause's active incident, opening or reopening one if needed.

        Correlation is by root-cause key, not incident ID. A recurrence soon after
        resolution reopens that incident; after the cooldown the fault is recorded
        again under a fresh ID.
        """
        reopened = self._reopen_recent(root)
        incident, created = self.store.upsert_incident(
            "inc-" + uuid.uuid4().hex[:10], title, severity.value, root, evidence
        )
        if created or reopened:
            self._announce(incident, reopened=reopened, investigate=investigate)
        return incident

    def _announce(self, incident: dict[str, Any], *, reopened: bool, investigate: bool) -> None:
        """Notify about a new or reopened incident and start its investigation."""
        self._notify(EVENT_OPENED, incident, reopened=reopened)
        if investigate and self.store.transition_status(incident["id"], "open", "investigating"):
            self.store.add_event(
                incident["id"], "investigation_started", "Aegis is collecting evidence"
            )
            self._spawn_investigation(incident["id"])

    def ingest_alerts(self, alerts: Sequence[AlertmanagerAlert]) -> dict[str, int]:
        """File Alertmanager alerts as incidents, and resolve the ones it says have resolved.

        Each distinct alertname and service is one incident, opened or refreshed like a polled
        signal (so notifications and reopening behave the same). The polling engine never reads
        these signals, so Alertmanager's `resolved` is the only thing that closes them, once
        every instance that fired has resolved.
        """
        counts = {"received": len(alerts), "opened": 0, "updated": 0, "resolved": 0, "ignored": 0}
        # Firing first: a notification that replaces an instance must not resolve in between.
        for alert in sorted(alerts, key=lambda item: item.status == "resolved"):
            mapped = map_alert(alert)
            if mapped is None:
                counts["ignored"] += 1
            elif alert.status == "resolved":
                counts[self._resolve_external(mapped)] += 1
            else:
                counts[self._record_external(mapped)] += 1
        return counts

    def _record_external(self, mapped: MappedAlert) -> str:
        """File one firing alert; returns the ingest count it belongs to."""
        incident, outcome = self.store.record_alert(
            "inc-" + uuid.uuid4().hex[:10],
            mapped.title,
            mapped.severity.value,
            mapped.root,
            mapped.evidence,
            mapped.instance,
            reopen_seconds=self.settings.reopen_cooldown_seconds,
        )
        if outcome == "stale":
            return "ignored"
        if outcome == "updated":
            return "updated"
        self._announce(incident, reopened=outcome == "reopened", investigate=True)
        return "opened"

    def _resolve_external(self, mapped: MappedAlert) -> str:
        """Apply one resolved alert; returns the ingest count it belongs to."""
        incident, outcome = self.store.resolve_alert(
            mapped.root, mapped.instance, resolvable=AUTO_RESOLVABLE | {"investigating"}
        )
        if incident is not None and outcome == "resolved":
            self._notify(EVENT_RESOLVED, incident, resolution="alertmanager")
        return outcome

    def _reopen_recent(self, root: str) -> bool:
        """Reopen the incident for this root cause if it resolved within the cooldown."""
        cooldown = self.settings.reopen_cooldown_seconds
        if cooldown <= 0 or self.store.find_active_by_root(root):
            return False
        cutoff = datetime.now(UTC) - timedelta(seconds=cooldown)
        for incident in self.store.list_incidents(limit=RECENT_INCIDENT_LOOKBACK):
            if incident["root_cause_key"] != root or incident["status"] != "resolved":
                continue
            resolved_at = incident.get("resolved_at")
            if not resolved_at or datetime.fromisoformat(resolved_at) < cutoff:
                continue
            if self.store.transition_status(incident["id"], "resolved", "open"):
                self.store.update_incident(incident["id"], resolved_at=None)
                self.store.add_event(
                    incident["id"],
                    "reopened",
                    f"Signal returned within {cooldown}s of resolution; reopened instead of opening a new incident",
                )
                return True
        return False

    def _check_blind(self) -> dict[str, Any] | None:
        """Open one telemetry incident once any signal has been unreadable for too long.

        Without it an outage of Prometheus or of a watched service would look like a
        healthy service forever. The incident is for the operator: there is nothing for
        the investigator to analyse, and it resolves when the signals come back.
        """
        limit = self.settings.blind_seconds
        if limit <= 0:
            return None
        now = self._clock()
        blind = sorted(name for name, since in self._blind_since.items() if now - since > limit)
        if not blind:
            return None
        evidence = {
            "rule": "telemetry_blind",
            "blind_rules": blind,
            "blind_seconds": round(now - min(self._blind_since[name] for name in blind)),
            "threshold": limit,
            "evaluated_at": utc_now(),
            "source": "aegis",
        }
        return self._record(
            BLIND_ROOT, "Aegis cannot read its telemetry", Severity.HIGH, evidence, investigate=False
        )

    def _spawn_investigation(self, incident_id: str) -> None:
        """Queue an investigation for the capped workers; `stop()` waits for the running ones.

        The workers are daemon threads, as they always were: an investigation stuck in a slow
        LLM call must not hold the process open past the shutdown grace.
        """
        with self._investigations_lock:
            if len(self._investigations) >= MAX_INVESTIGATIONS:
                self._investigation_queue.append(incident_id)
                return
            worker = threading.Thread(
                target=self._investigation_worker,
                args=(incident_id,),
                name=f"aegis-investigate-{len(self._investigations)}",
                daemon=True,
            )
            self._investigations.add(worker)
            worker.start()

    def _investigation_worker(self, incident_id: str) -> None:
        """Investigate `incident_id`, then take queued investigations until there are none."""
        while True:
            self._investigate(incident_id)
            with self._investigations_lock:
                if not self._investigation_queue:
                    self._investigations.discard(threading.current_thread())
                    return
                incident_id = self._investigation_queue.popleft()

    def _investigate(self, incident_id: str) -> None:
        """Run agent investigation in a background thread; it never dies with the incident stuck."""
        try:
            self.agent.investigate(incident_id)
        except Exception as exc:
            logger.exception("Investigation of %s failed", incident_id)
            try:
                self.store.add_event(incident_id, "agent_error", error_summary(exc))
                # Back to open so it can resolve or be re-investigated; a status that
                # already moved on (approved, resolved) is left alone.
                self.store.transition_status(incident_id, "investigating", "open")
            except Exception:
                logger.exception("Could not record the failed investigation of %s", incident_id)

    def _resolve_missing(
        self, fired_ids: set[str], unverified_roots: Collection[str] = ()
    ) -> None:
        """Resolve incidents that haven't fired for N cycles.

        Auto-resolution applies to ``open`` incidents and to ``recommendation_pending``
        ones: with the signal gone nobody needs to approve the recommendation, so it
        expires (a ``recommendation_expired`` event) instead of waiting forever.
        Missing signals during ``investigating``, ``approved`` or ``executing`` do not
        mean remediation finished; resolving there would close the incident before the
        operator-approved action runs. An incident whose
        signal could not be read this cycle (``unverified_roots``) neither
        accumulates misses nor resolves, so a Prometheus outage cannot close it.
        """
        active = self.store.active_incidents()
        # Alertmanager incidents are closed by Alertmanager, not by this engine's silence.
        active_ids = {
            incident["id"]
            for incident in active
            if not incident["root_cause_key"].startswith(ALERTMANAGER_ROOT_PREFIX)
        }

        degraded = {
            incident["id"]
            for incident in active
            if incident["id"] in active_ids and incident["root_cause_key"] in unverified_roots
        }
        self._note_degraded(degraded)

        for incident_id in active_ids:
            if incident_id in degraded:
                self._misses.pop(incident_id, None)
                continue
            if incident_id in fired_ids:
                self._misses[incident_id] = 0
                continue

            incident = self.store.get_incident(incident_id)
            if not incident or incident["status"] in {"resolved", "closed"}:
                self._misses.pop(incident_id, None)
                continue

            if incident["status"] not in AUTO_RESOLVABLE:
                # Clear accumulated misses so a post-remediation incident gets
                # a full resolution window after it returns to ``open``.
                self._misses.pop(incident_id, None)
                continue

            self._misses[incident_id] = self._misses.get(incident_id, 0) + 1
            if self._misses[incident_id] < self.settings.resolution_cycles:
                continue

            # Re-check after the threshold: the status may have advanced since
            # the snapshot above (e.g. an investigation completing in another thread).
            incident = self.store.get_incident(incident_id)
            if not incident or incident["status"] not in AUTO_RESOLVABLE:
                self._misses.pop(incident_id, None)
                continue

            status = incident["status"]
            # Atomic: an approval that landed since the read above keeps the incident alive.
            resolved = self.store.merge_incident(
                incident_id, status="resolved", resolved_at=utc_now(), only_if_status={status}
            )
            if resolved:
                if status == "open":
                    self.store.add_event(
                        incident_id, "resolved", "Signals returned below the alert threshold"
                    )
                else:
                    self.store.add_event(
                        incident_id,
                        "recommendation_expired",
                        "Signals returned below the alert threshold before the recommendation "
                        "was approved; the recommendation expired",
                    )
                self._notify(
                    EVENT_RESOLVED,
                    resolved,
                    resolution="automatic",
                    reason="signals_cleared" if status == "open" else "recommendation_expired",
                )
            self._misses.pop(incident_id, None)

    def _prune_history(self) -> None:
        """Delete resolved history older than AEGIS_RETENTION_DAYS and audit entries older than
        AEGIS_AUDIT_RETENTION_DAYS, at most hourly.

        Never raises: a failed prune is retried next hour and must not fail a cycle.
        """
        days = self.settings.retention_days
        audit_days = self.settings.audit_retention_days
        now = self._clock()
        if (days <= 0 and audit_days <= 0) or (
            self._last_prune is not None and now - self._last_prune < PRUNE_INTERVAL_SECONDS
        ):
            return
        self._last_prune = now
        if days > 0:
            try:
                removed = self.store.prune(older_than_days=days)
            except Exception:
                logger.exception("Pruning history older than %d days failed", days)
            else:
                if removed["incidents"]:
                    logger.info("Pruned history older than %d days: %s", days, removed)
        if audit_days > 0:
            try:
                audit_removed = self.store.prune_audit(older_than_days=audit_days)
            except Exception:
                logger.exception("Pruning audit entries older than %d days failed", audit_days)
            else:
                if audit_removed:
                    logger.info("Pruned %d audit entries older than %d days", audit_removed, audit_days)

    def _note_degraded(self, degraded: set[str]) -> None:
        """Record once per outage that an incident's signal cannot be read."""
        for incident_id in degraded - self._degraded:
            self.store.add_event(
                incident_id,
                "telemetry_unavailable",
                "Aegis cannot read this incident's signal; it will not auto-resolve until it can",
            )
        self._degraded = degraded

    def _notify(self, event: str, incident: dict[str, Any], **extra: Any) -> None:
        """Queue a notification; a notifier failure must never fail detection."""
        if self.notifier is None:
            return
        try:
            self.notifier.notify(event, incident, **extra)
        except Exception:
            logger.exception("Queueing %s notification for %s failed", event, incident.get("id"))
