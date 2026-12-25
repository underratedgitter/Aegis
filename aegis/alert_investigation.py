"""Deterministic, advisory investigation of an incident filed from Alertmanager.

The alert's labels only select things the operator configured: the service they name is
looked up in the catalog, and that service's own signals, logs and runbooks are read. No
label or annotation is put into a query or fetched. Nothing here proposes a fix, and no
conclusion is ever stated with high confidence: Aegis did not observe the alert's condition.
"""

from __future__ import annotations

import logging
import re
import time
from typing import TYPE_CHECKING, Any

from aegis.alertmanager import SERVICE_LABELS
from aegis.errors import error_summary
from aegis.models import ALERTMANAGER_ROOT_PREFIX, Evidence
from aegis.redact import redact_text
from aegis.storage import utc_now
from aegis.telemetry import query_source

if TYPE_CHECKING:
    from collections.abc import Callable, Collection

    from aegis.catalog import Catalog, ServiceSpec, SignalSpec
    from aegis.storage import Store

logger = logging.getLogger(__name__)

# Bounds on one investigation.
MAX_SIGNAL_QUERIES = 12
DEADLINE_SECONDS = 20.0
LOG_LINES_READ = 50
LOG_LINES_KEPT = 5
PAST_INCIDENTS = 3
DETAIL_CHARS = 500
PROBLEM_LEVELS = frozenset({"error", "critical", "fatal", "warn", "warning"})


def _detail(text: str) -> str:
    """Untrusted or free text as it is kept in evidence: credentials scrubbed, then clipped."""
    text = redact_text(text)
    return text if len(text) <= DETAIL_CHARS else text[: DETAIL_CHARS - 1] + "\u2026"


def _service_label(labels: dict[str, str]) -> str:
    return next((labels[k].strip() for k in SERVICE_LABELS if labels.get(k, "").strip()), "")


class AlertInvestigation:
    """Collects the evidence for one incident and says what it does and does not show."""

    def __init__(
        self,
        catalog: Catalog,
        telemetry: Any,
        store: Store,
        read_logs: Callable[[str, int], list[dict[str, Any]]],
        read_runbook: Callable[[str], str],
        runbook_slugs: Collection[str],
    ):
        self.catalog = catalog
        self.telemetry = telemetry
        self.store = store
        self.read_logs = read_logs
        self.read_runbook = read_runbook
        self.runbook_slugs = runbook_slugs

    def run(self, incident: dict[str, Any], advice: str) -> dict[str, Any]:
        latest = incident["data"].get("latest_evidence") or {}
        labels: dict[str, str] = latest.get("labels") or {}
        alert_name = str(latest.get("alertname") or "the alert")
        evidence = self._alert_evidence(latest, labels)
        unknowns: list[str] = []
        steps: list[str] = ["Inspect the instances that are still firing, listed with this incident."]
        tools = ["get_alert"]

        label = _service_label(labels)
        service = next((s for s in self.catalog.services if s.name == label), None)
        breaching: list[tuple[SignalSpec, float]] = []
        readable = 0
        problems = 0
        if service is None:
            unknowns.append(
                f"No catalog service is named {_detail(label)!r}, so no metrics or logs were collected."
                if label
                else "The alert has no service or job label, so no metrics or logs were collected."
            )
            steps.append(
                "Add the affected service to the service catalog (see Setup) so that its metrics "
                "and logs are collected next time."
            )
        else:
            metrics, breaching, readable = self._signals(service, unknowns)
            evidence += metrics
            logs, problems = self._logs(service, unknowns)
            evidence += logs
            tools += ["get_current_metrics", "get_recent_logs"]

        evidence += self._runbook(service, alert_name, breaching, unknowns, steps)
        past = self._past(incident, service)
        evidence += past
        if not past:
            unknowns.append("No earlier resolved incident of this alert or service is recorded.")
        tools += ["read_runbook", "find_similar_incidents"]
        unknowns.append("The root cause is not established; deployments and configuration changes were not checked.")

        for signal, _ in breaching:
            cause = self.catalog.cause(signal.cause)
            steps += list(cause.next_checks) if cause else []
        if problems and service:
            steps.append(f"Read the {service.name} error logs from around the time the alert started.")
        started = latest.get("starts_at") or incident["first_seen"]
        target = service.name if service else "the affected service"
        steps.append(f"Check what changed on {target} shortly before {_detail(str(started))}.")

        hypothesis, confidence = self._conclude(alert_name, service, breaching, readable)
        return {
            "hypothesis": f"{hypothesis} {advice}.",
            "confidence": confidence,
            "service": service.name if service else None,
            "evidence": [item.model_dump() for item in evidence],
            "unknowns": unknowns,
            "recommendation": None,
            "next_checks": list(dict.fromkeys(steps)),
            "tools_used": tools,
            "generated_at": utc_now(),
        }

    @staticmethod
    def _alert_evidence(latest: dict[str, Any], labels: dict[str, str]) -> list[Evidence]:
        at = latest.get("starts_at") or None
        found = [
            Evidence(source="alert", label=key, detail=_detail(value), at=at)
            for key, value in (latest.get("annotations") or {}).items()
            if value
        ]
        if labels:
            text = ", ".join(f"{key}={value}" for key, value in labels.items())
            found.append(Evidence(source="alert", label="labels", detail=_detail(text), at=at))
        return found

    def _signals(
        self, service: ServiceSpec, unknowns: list[str]
    ) -> tuple[list[Evidence], list[tuple[SignalSpec, float]], int]:
        """Read the service's own catalog signals, its liveness first."""
        signals = sorted(
            (s for s in self.catalog.signals if s.service == service.name),
            key=lambda s: s.name != service.liveness,
        )
        if not signals:
            unknowns.append(f"The catalog has no signals for {service.name}, so no metrics were collected.")
        if len(signals) > MAX_SIGNAL_QUERIES:
            unknowns.append(f"Only {MAX_SIGNAL_QUERIES} of {len(signals)} signals of {service.name} were read.")
        deadline = time.monotonic() + DEADLINE_SECONDS
        evidence: list[Evidence] = []
        breaching: list[tuple[SignalSpec, float]] = []
        for signal in signals[:MAX_SIGNAL_QUERIES]:
            if time.monotonic() >= deadline:
                unknowns.append(f"{signal.name} was not read: the investigation ran out of time.")
                continue
            result: dict[str, Any]
            try:
                result = query_source(self.telemetry, signal.source, signal.query)
            except Exception as exc:
                logger.warning("Reading signal %s failed: %s", signal.name, exc)
                result = {"error": error_summary(exc)}
            value = result.get("value")
            if value is None:
                why = result.get("error") or "the query returned no data"
                unknowns.append(f"{signal.name} is unknown: {_detail(str(why))}.")
                continue
            over = value > signal.threshold if signal.direction == "gt" else value < signal.threshold
            if over:
                breaching.append((signal, value))
            state = "breaching" if over else "within"
            sign = ">" if signal.direction == "gt" else "<"
            evidence.append(
                Evidence(
                    source=signal.source,
                    label=signal.name,
                    detail=f"{value:g}, {state} its threshold ({sign} {signal.threshold:g}).\nQuery: {signal.query}",
                    at=utc_now(),
                )
            )
        over_first = {signal.name for signal, _ in breaching}
        evidence.sort(key=lambda item: item.label not in over_first)
        return evidence, breaching, len(evidence)

    def _logs(self, service: ServiceSpec, unknowns: list[str]) -> tuple[list[Evidence], int]:
        """The service's newest error and warning lines, else its newest lines."""
        try:
            lines = self.read_logs(service.name, LOG_LINES_READ)
        except Exception as exc:
            logger.warning("Reading logs of %s failed: %s", service.name, exc)
            lines = []
        if not lines:
            unknowns.append(
                f"No log lines were read for {service.name}: there are none, or the log source is unavailable."
            )
        problems = [line for line in lines if str(line.get("level", "")).lower() in PROBLEM_LEVELS]
        if lines and not problems:
            unknowns.append(f"The recent {service.name} log lines read contain no errors or warnings.")
        evidence = [
            Evidence(
                source="logs",
                label=f"{service.name} {line.get('level') or 'log'}".strip(),
                detail=_detail(str(line.get("message", ""))),
                at=str(line["ts"]) if line.get("ts") else None,
            )
            for line in (problems or lines)[:LOG_LINES_KEPT]
        ]
        return evidence, len(problems)

    def _runbook(
        self,
        service: ServiceSpec | None,
        alert_name: str,
        breaching: list[tuple[SignalSpec, float]],
        unknowns: list[str],
        steps: list[str],
    ) -> list[Evidence]:
        """A runbook named after the alert, else one the catalog lists for this service."""
        words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", alert_name).lower()
        kebab = re.sub(r"[^a-z0-9]+", "-", words).strip("-")
        named = ([f"{service.name}-{kebab}"] if service else []) + [kebab]
        slug = next((s for s in named if s in self.runbook_slugs), None)
        how = "named after this alert"
        if slug is None and service:
            own = [s for s, _ in breaching] + [s for s in self.catalog.signals if s.service == service.name]
            for signal in own:
                cause = self.catalog.cause(signal.cause)
                listed = signal.runbook or (cause.runbook if cause else None)
                if listed in self.runbook_slugs:
                    slug, how = listed, f"listed in the catalog for signal {signal.name}"
                    break
        if slug is None:
            unknowns.append(f"No runbook matches this alert; one named {kebab}.md would be picked up.")
            return []
        steps.append(f"Follow the runbook {slug}.")
        return [Evidence(source="runbook", label=slug, detail=f"Runbook {how}.\n{_detail(self.read_runbook(slug))}")]

    def _past(self, incident: dict[str, Any], service: ServiceSpec | None) -> list[Evidence]:
        """Finished incidents of this alert, then of other alerts on the same service."""
        root = incident["root_cause_key"]
        found = self.store.similar_incidents(root, incident["id"], 20)
        kept = [
            item
            for item in found
            if item["root_cause_key"] == root or (service and self._service_of(item) == service.name)
        ]
        evidence = []
        for item in kept[:PAST_INCIDENTS]:
            what = "This alert" if item["root_cause_key"] == root else f"Another alert, {item['title']},"
            note = item.get("resolution_note")
            how = f"Resolution note: {note}" if note else "No resolution note was recorded."
            evidence.append(
                Evidence(
                    source="incident_memory",
                    label=str(item["id"]),
                    detail=_detail(f"{what} started {item['first_seen']} and is resolved. {how}"),
                    at=item.get("resolved_at"),
                )
            )
        return evidence

    def _service_of(self, memory: dict[str, Any]) -> str:
        """The service a past alert incident named, or "" for any other incident."""
        if not memory["root_cause_key"].startswith(ALERTMANAGER_ROOT_PREFIX):
            return ""
        stored = self.store.get_incident(memory["id"]) or {}
        labels = ((stored.get("data") or {}).get("latest_evidence") or {}).get("labels") or {}
        return _service_label(labels)

    @staticmethod
    def _conclude(
        alert_name: str,
        service: ServiceSpec | None,
        breaching: list[tuple[SignalSpec, float]],
        readable: int,
    ) -> tuple[str, str]:
        where = f" for {service.name}" if service else ""
        alert = f"Alertmanager reports {_detail(alert_name)}{where}."
        if service and breaching:
            names = ", ".join(signal.name for signal, _ in breaching)
            if any(signal.name == service.liveness for signal, _ in breaching):
                return f"{alert} Aegis's liveness check also fails: {service.name} is likely down.", "medium"
            return (
                f"{alert} Aegis's own readings agree something is wrong ({names} breaching); "
                "what is causing it is not established.",
                "medium",
            )
        if readable:
            return (
                f"{alert} The signals Aegis read are within their thresholds, so it cannot confirm "
                "or explain the alert.",
                "low",
            )
        return f"{alert} Aegis collected no readings that could explain it.", "low"
