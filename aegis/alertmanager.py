"""Map Alertmanager alerts onto incidents.

Everything in an alert is operator-controlled text at best and attacker-controlled at worst
(any label a scraped target can set), so it is clipped before it reaches a title, the
timeline, the UI or a prompt.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from aegis.alert_instances import AlertInstance, identify
from aegis.models import ALERTMANAGER_ROOT_PREFIX, Severity
from aegis.storage import utc_now

if TYPE_CHECKING:
    from aegis.models import AlertmanagerAlert

NAME_MAX_CHARS = 100
TITLE_MAX_CHARS = 200
LABEL_KEY_MAX_CHARS = 100
LABEL_VALUE_MAX_CHARS = 200
MAX_LABELS = 20
DESCRIPTION_MAX_CHARS = 1000
# The labels kept first when there are more than MAX_LABELS.
LEADING_LABELS = ("alertname", "service", "severity")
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


def map_alert(alert: AlertmanagerAlert) -> MappedAlert | None:
    """The incident an alert belongs to, or None when it has no alertname to identify it."""
    name = alert.labels.get("alertname", "").strip()
    if not name:
        return None
    root = ALERTMANAGER_ROOT_PREFIX + _clip(name, NAME_MAX_CHARS)
    service = next((alert.labels[k].strip() for k in SERVICE_LABELS if alert.labels.get(k, "").strip()), "")
    if service:
        root += ":" + _clip(service, NAME_MAX_CHARS)
    ordered = [k for k in LEADING_LABELS if k in alert.labels] + sorted(
        k for k in alert.labels if k not in LEADING_LABELS
    )
    summary = alert.annotations.get("summary", "").strip()
    evidence = {
        "source": "alertmanager",
        "alertname": _clip(name, NAME_MAX_CHARS),
        "labels": {
            _clip(k, LABEL_KEY_MAX_CHARS): _clip(alert.labels[k], LABEL_VALUE_MAX_CHARS)
            for k in ordered[:MAX_LABELS]
        },
        "annotations": {
            "summary": _clip(summary, TITLE_MAX_CHARS),
            "description": _clip(alert.annotations.get("description", ""), DESCRIPTION_MAX_CHARS),
        },
        "starts_at": _clip(alert.startsAt or "", 40),
        "fingerprint": _clip(alert.fingerprint or "", NAME_MAX_CHARS),
        "evaluated_at": utc_now(),
    }
    return MappedAlert(
        root=root,
        title=_clip(summary or name, TITLE_MAX_CHARS),
        severity=SEVERITIES.get(alert.labels.get("severity", "").strip().lower(), Severity.MEDIUM),
        evidence=evidence,
        instance=identify(alert.fingerprint or "", alert.labels, alert.startsAt or ""),
    )
