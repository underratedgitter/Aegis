"""Map Alertmanager alerts onto incidents.

Everything in an alert is operator-controlled text at best and attacker-controlled at worst
(any label a scraped target can set), so it is redacted and clipped here, before it reaches
storage and from there a title, the timeline, the UI, a notification or a prompt.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from aegis.alert_instances import AlertInstance, Tracking, identify
from aegis.models import ALERTMANAGER_ROOT_PREFIX, Severity
from aegis.redact import redact_label, redact_secrets, secret_values
from aegis.storage import CLOSED_STATUSES, utc_now

if TYPE_CHECKING:
    from collections.abc import Collection

    from aegis.models import AlertmanagerAlert

NAME_MAX_CHARS = 100
TITLE_MAX_CHARS = 200
LABEL_KEY_MAX_CHARS = 100
LABEL_VALUE_MAX_CHARS = 200
MAX_LABELS = 20
DESCRIPTION_MAX_CHARS = 1000
# Read past a limit before redacting, so that a credential straddling it is still recognised.
REDACTION_MARGIN = 500
# Incident data taken from alerts, and timeline events that quote it. The rest is written by
# Aegis or by operators, whose names and notes stay as they are.
ALERT_DATA_KEYS = ("latest_evidence", "evidence", "alert_instances", "investigation")
ALERT_EVENT_KINDS = frozenset({"detected", "signal", "severity_raised"})
# The labels kept first when there are more than MAX_LABELS.
LEADING_LABELS = ("alertname", "service", "job", "severity")
# Labels that say which service an alert is about, tried in order; the first becomes part of
# the incident's identity so the same alert on two services is two incidents.
SERVICE_LABELS = ("service", "job")

SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.LOW,
}


@dataclass(frozen=True)
class MappedAlert:
    root: str
    title: str
    severity: Severity
    evidence: dict[str, Any]
    instance: AlertInstance


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _text(text: str, limit: int, known: Collection[str]) -> str:
    """Free text from an alert as it is stored."""
    return _clip(redact_secrets(text[: limit + REDACTION_MARGIN], known), limit)


def _identity(name: str) -> str:
    """A name as it appears in an incident's identity.

    A redacted name carries a digest of the original, so that two names that redact alike
    stay two incidents.
    """
    name = _clip(name, NAME_MAX_CHARS)
    shown = redact_secrets(name)
    if shown == name:
        return name
    return f"{_clip(shown, NAME_MAX_CHARS)}~{hashlib.sha256(name.encode(errors='replace')).hexdigest()[:12]}"


def _root(name: str, labels: dict[str, str]) -> str:
    service = next((labels[k].strip() for k in SERVICE_LABELS if labels.get(k, "").strip()), "")
    root = ALERTMANAGER_ROOT_PREFIX + _identity(name)
    return f"{root}:{_identity(service)}" if service else root


def map_alert(alert: AlertmanagerAlert) -> MappedAlert | None:
    """The incident an alert belongs to, or None when it has no alertname to identify it."""
    name = alert.labels.get("alertname", "").strip()
    if not name:
        return None
    known = secret_values(alert.labels)
    ordered = [k for k in LEADING_LABELS if k in alert.labels] + sorted(
        k for k in alert.labels if k not in LEADING_LABELS
    )
    summary = alert.annotations.get("summary", "").strip()
    evidence = {
        "source": "alertmanager",
        "alertname": _text(name, NAME_MAX_CHARS, known),
        "labels": {
            _text(k, LABEL_KEY_MAX_CHARS, ()): _clip(
                redact_label(k, alert.labels[k][: LABEL_VALUE_MAX_CHARS + REDACTION_MARGIN]),
                LABEL_VALUE_MAX_CHARS,
            )
            for k in ordered[:MAX_LABELS]
        },
        "annotations": {
            "summary": _text(summary, TITLE_MAX_CHARS, known),
            "description": _text(alert.annotations.get("description", ""), DESCRIPTION_MAX_CHARS, known),
        },
        "starts_at": _clip(alert.startsAt or "", 40),
        "fingerprint": _clip(alert.fingerprint or "", NAME_MAX_CHARS),
        "evaluated_at": utc_now(),
    }
    return MappedAlert(
        root=_root(name, alert.labels),
        title=_text(summary or name, TITLE_MAX_CHARS, known),
        severity=SEVERITIES.get(alert.labels.get("severity", "").strip().lower(), Severity.MEDIUM),
        evidence=evidence,
        instance=identify(
            alert.fingerprint or "",
            alert.labels,
            alert.startsAt or "",
            # A firing alert's endsAt is when it expires, not when it ended.
            (alert.endsAt or "") if alert.status == "resolved" else "",
        ),
    )


def _scrub(value: Any, known: Collection[str]) -> Any:
    """Every string in stored JSON, redacted. Keys, and so instance identities, stay as they are."""
    if isinstance(value, str):
        return redact_secrets(value, known)
    if isinstance(value, list):
        return [_scrub(item, known) for item in value]
    if not isinstance(value, dict):
        return value
    scrubbed = {key: _scrub(item, known) for key, item in value.items() if key != "fingerprint"}
    if "fingerprint" in value:
        scrubbed["fingerprint"] = value["fingerprint"]
    if isinstance(value.get("labels"), dict):
        scrubbed["labels"] = {key: redact_label(key, str(item)) for key, item in value["labels"].items()}
    return scrubbed


def _cited_labels(citations: list[dict[str, Any]]) -> list[dict[str, str]]:
    """The labels an investigation quoted, as "key=value, ..." text."""
    return [
        dict(part.split("=", 1) for part in str(item.get("detail", "")).split(", ") if "=" in part)
        for item in citations
        if item.get("source") == "alert" and item.get("label") == "labels"
    ]


def scrub_incident(
    incident: dict[str, Any], events: list[dict[str, Any]], history_limit: int
) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    """Redact an incident that an earlier release stored with its alert as received.

    Returns:
        The incident and the events that changed, or None when there is nothing to redact.
    """
    data = incident["data"]
    records = [data.get("latest_evidence") or {}, *data.get("evidence", [])]
    records += (data.get("alert_instances") or {}).values()
    records += [event["data"] for event in events if event["kind"] in ALERT_EVENT_KINDS]
    cited = list((data.get("investigation") or {}).get("evidence") or [])
    for event in events:
        if event["kind"] == "agent_completed":
            cited += event["data"].get("citations") or []
    # Citations and timeline events can outlive the evidence, which is trimmed.
    label_sets = [record.get("labels") or {} for record in records] + _cited_labels(cited)
    known = {value for labels in label_sets for value in secret_values(labels)}

    cleaned = {**data, **{key: _scrub(data[key], known) for key in ALERT_DATA_KEYS if key in data}}
    latest = data.get("latest_evidence") or {}
    name, labels = str(latest.get("alertname") or ""), latest.get("labels") or {}
    root = _root(name, labels)
    # Only a name that needs redacting moves; an already redacted root is left alone.
    if not name or root == _root(redact_secrets(name), {k: redact_label(k, v) for k, v in labels.items()}):
        root = incident["root_cause_key"]
    title = redact_secrets(incident["title"], known)
    changed_events = []
    for event in events:
        if event["kind"] in ALERT_EVENT_KINDS or event["kind"] == "agent_completed":
            new = {**event, "message": redact_secrets(event["message"], known), "data": _scrub(event["data"], known)}
        else:
            new = {**event, "message": event["message"]}
            for value in sorted(known, key=len, reverse=True):
                new["message"] = new["message"].replace(value, "[redacted:secret]")
        if new != event:
            changed_events.append(new)

    if cleaned == data and title == incident["title"] and root == incident["root_cause_key"] and not changed_events:
        return None
    if "alert_instances" not in data:
        # Identities come from the labels as stored; rebuild them before those are redacted.
        reopened = incident["status"] in CLOSED_STATUSES or any(event["kind"] == "reopened" for event in events)
        cleaned.update(Tracking.load(data, history_limit, reopened=reopened).data())
    return {**incident, "title": title, "root_cause_key": root, "data": cleaned}, changed_events
