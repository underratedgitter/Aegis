"""Which instances of an Alertmanager incident are still firing.

An incident covers one alert name and service; every pod or target behind it is an instance
with its own fingerprint. The incident may only resolve when no tracked instance is firing.
The state lives in the incident's data, so it is written in the same transaction as the
incident, survives restarts and is pruned with it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, TypedDict

from aegis.redact import redact_label

# Bounds the size of one incident; beyond it Aegis stops resolving the incident by itself.
MAX_INSTANCES = 100
MAX_LABELS = 8
LABEL_CHARS = 100
FINGERPRINT_CHARS = 100
# Shown first: what usually tells instances apart. The incident already names the others.
LEADING_LABELS = ("pod", "instance", "namespace", "container")
SHARED_LABELS = ("alertname", "severity", "service")


class InstanceRecord(TypedDict):
    status: Literal["firing", "resolved"]
    starts_at: str
    updated_at: str
    labels: dict[str, str]


def _utc(text: str) -> str:
    """An alert timestamp as fixed-width UTC ISO text, or "" when absent or unreadable."""
    try:
        moment = datetime.fromisoformat(text)
        if moment.year <= 1:  # Go's zero time
            return ""
        return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).astimezone(UTC).isoformat(
            timespec="microseconds"
        )
    except (ValueError, OverflowError):
        return ""


@dataclass(frozen=True)
class AlertInstance:
    key: str
    starts_at: str
    labels: dict[str, str]
    ends_at: str = ""

    def is_older_than(self, known: InstanceRecord | None) -> bool:
        """Whether this notification is about an earlier episode than the one recorded.

        An equal start is not older: the latest delivery wins, so a firing alert is never
        discarded on a tie. Alertmanager keeps the earliest start when it merges alerts, so a
        resolution that says when it ended is older only if it ended before the recorded start.
        """
        when = self.ends_at or self.starts_at
        return bool(known and when and when < known["starts_at"])

    def record(self, status: Literal["firing", "resolved"], known: InstanceRecord | None) -> InstanceRecord:
        return {
            "status": status,
            "starts_at": max(self.starts_at, known["starts_at"] if known else ""),
            "updated_at": datetime.now(UTC).isoformat(),
            "labels": self.labels,
        }


def identify(fingerprint: str, labels: dict[str, str], starts_at: str, ends_at: str = "") -> AlertInstance:
    """The instance an alert is about: its fingerprint, else a digest of all its labels."""
    if fingerprint:
        key = "fp:" + fingerprint[:FINGERPRINT_CHARS]
    else:
        canonical = json.dumps(sorted(labels.items()))
        key = "labels:" + hashlib.sha256(canonical.encode(errors="replace")).hexdigest()[:32]
    shown = [k for k in LEADING_LABELS if k in labels] + sorted(
        k for k in labels if k not in LEADING_LABELS + SHARED_LABELS
    )
    return AlertInstance(
        key,
        _utc(starts_at),
        {k[:LABEL_CHARS]: redact_label(k, labels[k][: LABEL_CHARS * 6])[:LABEL_CHARS] for k in shown[:MAX_LABELS]},
        _utc(ends_at),
    )


@dataclass
class Tracking:
    """The instances of one incident. `complete` is False when some may be missing."""

    instances: dict[str, InstanceRecord]
    complete: bool = True

    @classmethod
    def load(cls, data: dict[str, Any], history_limit: int, *, reopened: bool = False) -> Tracking:
        """Read an incident's instances.

        An incident from before they were tracked is rebuilt from its evidence history. It was
        closed by any resolution then, so every alert in that history counts as firing. A full
        history may have dropped some, and a reopened one holds alerts whose resolution was
        already delivered; either makes the result incomplete.
        """
        if "alert_instances" in data:
            return cls(dict(data["alert_instances"]), not data.get("alert_tracking_incomplete"))
        history = data.get("evidence", [])
        tracking = cls({}, len(history) < history_limit and not reopened)
        for item in history:
            if item.get("source") == "alertmanager":
                seen = identify(item.get("fingerprint", ""), item.get("labels", {}), item.get("starts_at", ""))
                tracking.put(seen.key, seen.record("firing", tracking.instances.get(seen.key)))
        return tracking

    def put(self, key: str, record: InstanceRecord) -> None:
        """Set one instance, making room by forgetting the longest-resolved one."""
        if key not in self.instances and len(self.instances) >= MAX_INSTANCES:
            resolved = [k for k, v in self.instances.items() if v["status"] == "resolved"]
            if not resolved:
                self.complete = False
                return
            del self.instances[min(resolved, key=lambda k: self.instances[k]["updated_at"])]
        self.instances[key] = record

    def firing(self) -> int:
        return sum(record["status"] == "firing" for record in self.instances.values())

    def data(self) -> dict[str, Any]:
        return {"alert_instances": self.instances, "alert_tracking_incomplete": not self.complete}
