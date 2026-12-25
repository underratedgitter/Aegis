"""Read-only Kubernetes diagnostics for one catalog service's Deployment.

Only GET requests: the Deployment, its ReplicaSets, the pods those own, and the events of the
pods with a problem. No Secrets, no pod logs, no exec, nothing written. The switch, the
namespaces and the RBAC are separate from remediation (aegis/kubernetes.py), and neither
grants the other anything. Whatever cannot be read is reported as unknown, never as healthy.
"""

from __future__ import annotations

import json
import logging
import re
import ssl
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from aegis.models import KubernetesFinding, KubernetesReport
from aegis.redact import redact_text
from aegis.storage import utc_now

if TYPE_CHECKING:
    from collections.abc import Mapping

    from aegis.catalog import KubernetesSpec

logger = logging.getLogger(__name__)

# Bounds on one diagnosis: at most 3 list reads and one events read per inspected pod.
MAX_ITEMS = 100
MAX_EVENT_PODS = 5
MAX_EVENTS_READ = 20
MAX_EVENTS_KEPT = 3
MAX_FINDINGS = 10
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEADLINE_SECONDS = 15.0
CONNECT_TIMEOUT_SECONDS = 2.0
TEXT_CHARS = 300
# Non-zero exits that make a container worth reporting, and how long its last one stays current.
REPEATED_EXITS = 3
RECENT_SECONDS = 900.0
# A pod is not reported as Pending while it is only starting.
PENDING_SECONDS = 120.0

IMAGE_PULL_REASONS = ("ImagePullBackOff", "ErrImagePull")
# What may be put into a selector: Kubernetes label keys and values, and object names.
_LABEL_KEY = re.compile(r"(?:[a-z0-9.-]{1,253}/)?[A-Za-z0-9_.-]{1,63}")
_LABEL_VALUE = re.compile(r"[A-Za-z0-9_.-]{0,63}")
_NAME = re.compile(r"[a-z0-9.-]{1,253}")


@dataclass(frozen=True)
class DiagnosticsScope:
    """What may be read: catalog service -> Deployment, already limited to the allowed namespaces."""

    targets: Mapping[str, KubernetesSpec]
    api_url: str
    token_file: str
    ca_file: str
    timeout_seconds: float


class _UnreadableError(Exception):
    """Why something could not be read, in words safe to show."""


def _text(value: object) -> str:
    """Cluster text as it is kept: one line, credentials scrubbed, clipped."""
    text = redact_text(" ".join(str(value).split()))
    return text if len(text) <= TEXT_CHARS else text[: TEXT_CHARS - 1] + "\u2026"


class KubernetesDiagnostics:
    def __init__(self, scope: DiagnosticsScope, *, transport: httpx.BaseTransport | None = None):
        self.scope = scope
        verify: ssl.SSLContext | bool = True
        if transport is None and scope.api_url.startswith("https://"):
            verify = ssl.create_default_context(cafile=scope.ca_file.strip() or None)
        self._client = httpx.Client(
            base_url=scope.api_url.rstrip("/"),
            timeout=httpx.Timeout(float(scope.timeout_seconds), connect=CONNECT_TIMEOUT_SECONDS),
            verify=verify,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def diagnose(self, service: str, deadline: float | None = None) -> KubernetesReport | None:
        """What the service's pods show, or None when the service is outside the scope.

        Args:
            deadline: `time.monotonic()` to stop reading at, for several diagnoses together.
        """
        spec = self.scope.targets.get(service)
        if spec is None:
            return None
        report = KubernetesReport(
            service=service, namespace=spec.namespace, workload=spec.deployment, checked_at=utc_now()
        )
        try:
            self._inspect(spec, report, deadline or time.monotonic() + DEADLINE_SECONDS)
        except _UnreadableError as exc:
            report.notes.append(f"Pod state is unknown: {exc}.")
        except Exception as exc:  # cluster data of an unexpected shape must not fail the investigation
            logger.warning("Kubernetes diagnostics for %s failed: %s", service, type(exc).__name__)
            report.notes.append("Pod state is unknown: the API answer could not be understood.")
        return report

    def _inspect(self, spec: KubernetesSpec, report: KubernetesReport, deadline: float) -> None:
        apps = f"/apis/apps/v1/namespaces/{spec.namespace}"
        core = f"/api/v1/namespaces/{spec.namespace}"
        deployment = self._get(f"{apps}/deployments/{spec.deployment}", deadline)
        labels = (deployment["spec"].get("selector") or {}).get("matchLabels") or {}
        if not labels or not all(
            _LABEL_KEY.fullmatch(key) and _LABEL_VALUE.fullmatch(str(value)) for key, value in labels.items()
        ):
            raise _UnreadableError("the Deployment has no usable matchLabels selector")
        query = {"labelSelector": ",".join(f"{k}={v}" for k, v in sorted(labels.items())), "limit": str(MAX_ITEMS)}

        # A selector can match other workloads' pods, so only pods owned through this
        # Deployment's own ReplicaSets are looked at.
        replica_sets = self._get(f"{apps}/replicasets", deadline, query)
        owned = {
            item["metadata"]["uid"]
            for item in replica_sets.get("items", [])
            if _owned_by(item, {deployment["metadata"]["uid"]})
        }
        listing = self._get(f"{core}/pods", deadline, query)
        pods = [pod for pod in listing.get("items", [])[:MAX_ITEMS] if _owned_by(pod, owned)]
        truncated = any((answer.get("metadata") or {}).get("continue") for answer in (replica_sets, listing))
        if truncated:
            report.notes.append(f"Only the first {MAX_ITEMS} objects of a list were read; some pods may be missing.")

        report.findings.extend(_deployment_findings(spec, deployment))

        troubled = 0
        # Failed pods are leftovers that pile up: live ones come first, within both limits below.
        for pod in sorted(pods, key=lambda item: (item.get("status") or {}).get("phase") == "Failed"):
            found = _pod_findings(spec, pod)
            if not found:
                continue
            troubled += 1
            if troubled <= MAX_EVENT_PODS:
                self._add_events(core, pod["metadata"]["name"], found, report, deadline)
            report.findings.extend(found)
        if len(report.findings) > MAX_FINDINGS:
            report.notes.append(f"{len(report.findings) - MAX_FINDINGS} more findings are not listed.")
            del report.findings[MAX_FINDINGS:]
        if not pods:
            if not truncated:
                report.notes.append("The Deployment has no pods.")
        elif not report.findings:
            report.notes.append(f"No pod failure or scheduling problem was seen in {len(pods)} pods.")

    def _add_events(
        self, core: str, pod: str, found: list[KubernetesFinding], report: KubernetesReport, deadline: float
    ) -> None:
        if not _NAME.fullmatch(pod):
            return
        query = {
            "fieldSelector": f"involvedObject.kind=Pod,involvedObject.name={pod}",
            "limit": str(MAX_EVENTS_READ),
        }
        try:
            events = self._get(f"{core}/events", deadline, query).get("items", [])
        except _UnreadableError as exc:
            report.notes.append(f"Events of pod {pod} are unknown: {exc}.")
            return
        warnings = sorted(
            (e for e in events[:MAX_EVENTS_READ] if e.get("type") == "Warning"),
            key=lambda e: str(e.get("lastTimestamp") or e.get("eventTime") or ""),
            reverse=True,
        )
        lines = []
        for event in warnings[:MAX_EVENTS_KEPT]:
            seen = event.get("lastTimestamp") or event.get("eventTime") or "time not given"
            lines.append(f"event {_text(event.get('reason', ''))} ({_text(seen)}): {_text(event.get('message', ''))}")
        for finding in found:
            finding.evidence.extend(lines)

    def _get(self, path: str, deadline: float, params: Mapping[str, str] | None = None) -> dict[str, Any]:
        if time.monotonic() >= deadline:
            raise _UnreadableError("the diagnosis ran out of time")
        try:
            token = Path(self.scope.token_file).read_text(encoding="utf-8").strip()
        except OSError:
            raise _UnreadableError("the ServiceAccount token cannot be read") from None
        if not token:
            raise _UnreadableError("the ServiceAccount token file is empty")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        body = bytearray()
        try:
            with self._client.stream("GET", path, params=params, headers=headers) as response:
                if response.status_code != 200:
                    raise _UnreadableError(f"the API server answered HTTP {response.status_code}")
                for chunk in response.iter_bytes():
                    body += chunk
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise _UnreadableError("the API answer is larger than Aegis reads")
                    if time.monotonic() >= deadline:
                        raise _UnreadableError("the diagnosis ran out of time")
        except httpx.HTTPError as exc:
            raise _UnreadableError(f"the API server could not be reached ({type(exc).__name__})") from None
        data = json.loads(body)
        if not isinstance(data, dict):
            raise _UnreadableError("the API server answered with something other than an object")
        return data


def _age(timestamp: object) -> float:
    """Seconds since a Kubernetes timestamp; infinite when there is none or it cannot be read."""
    try:
        return (datetime.now(UTC) - datetime.fromisoformat(str(timestamp))).total_seconds()
    except (ValueError, TypeError):
        return float("inf")


def _owned_by(item: dict[str, Any], owners: set[str]) -> bool:
    return any(owner.get("uid") in owners for owner in item["metadata"].get("ownerReferences") or [])


def _deployment_findings(spec: KubernetesSpec, deployment: dict[str, Any]) -> list[KubernetesFinding]:
    """Pods that could not be created at all, such as over a quota or refused at admission."""
    return [
        KubernetesFinding(
            workload=f"deployment/{spec.deployment}",
            namespace=spec.namespace,
            resource=f"deployment/{spec.deployment}",
            condition="ReplicaFailure",
            evidence=[f"{_text(c.get('reason', 'unknown'))}: {_text(c.get('message', ''))}"],
            observed_at=_text(c["lastTransitionTime"]) if c.get("lastTransitionTime") else None,
            next_steps=[f"Read why pods are not created: kubectl describe deployment -n {spec.namespace} {spec.deployment}"],
        )
        for c in (deployment.get("status") or {}).get("conditions") or []
        if c.get("type") == "ReplicaFailure" and c.get("status") == "True"
    ]


def _pod_findings(spec: KubernetesSpec, pod: dict[str, Any]) -> list[KubernetesFinding]:
    name = str(pod["metadata"]["name"])[:253]
    status = pod.get("status") or {}
    pod_spec = pod.get("spec") or {}
    containers = {
        c.get("name"): c for c in [*(pod_spec.get("initContainers") or []), *(pod_spec.get("containers") or [])]
    }
    where = f"-n {spec.namespace} {name}"
    describe = f"kubectl describe pod {where}"

    def finding(resource: str, condition: str, evidence: list[str], at: object, steps: list[str]) -> KubernetesFinding:
        return KubernetesFinding(
            workload=f"deployment/{spec.deployment}",
            namespace=spec.namespace,
            resource=resource,
            condition=condition,
            evidence=evidence,
            observed_at=_text(at) if at else None,
            next_steps=steps,
        )

    found = []
    statuses = [*(status.get("initContainerStatuses") or []), *(status.get("containerStatuses") or [])]
    for container in statuses:
        cname = _text(container.get("name", ""))
        resource = f"pod/{name} container {cname}"
        state = container.get("state") or {}
        waiting = state.get("waiting") or {}
        ended = state.get("terminated") or (container.get("lastState") or {}).get("terminated") or {}
        restarts = f"restarts: {int(container.get('restartCount') or 0)}"
        last = []
        if ended:
            last.append(
                f"last exit: code {_text(ended.get('exitCode', 'unknown'))}, reason "
                f"{_text(ended.get('reason', 'unknown'))}, finished {_text(ended.get('finishedAt') or 'unknown')}"
            )
        said = [f"message: {_text(waiting['message'])}"] if waiting.get("message") else []

        if waiting.get("reason") == "CrashLoopBackOff":
            found.append(
                finding(
                    resource, "CrashLoopBackOff", [restarts, *last, *said], ended.get("finishedAt"),
                    [
                        f"Read the previous run's log: kubectl logs {where} -c {cname} --previous",
                        f"Compare with the last rollout: kubectl rollout history -n {spec.namespace} "
                        f"deployment/{spec.deployment}",
                    ],
                )
            )
        if ended.get("reason") == "OOMKilled":
            limit = ((containers.get(container.get("name")) or {}).get("resources") or {}).get("limits") or {}
            memory = f"memory limit: {_text(limit['memory'])}" if limit.get("memory") else "memory limit: none set"
            running = ["the container is running again now"] if state.get("running") else []
            found.append(
                finding(
                    resource, "OOMKilled", [memory, restarts, *last, *running], ended.get("finishedAt"),
                    [
                        f"Compare memory use before the kill with the limit: {describe}",
                        "Look for a leak or a recent change before raising the memory limit.",
                    ],
                )
            )
        restarting = waiting.get("reason") == "CrashLoopBackOff" or ended.get("reason") == "OOMKilled"
        failed = ended.get("exitCode") not in (None, 0) and int(container.get("restartCount") or 0) >= REPEATED_EXITS
        # A running container counts only while its last failure is recent.
        if not restarting and failed and (not state.get("running") or _age(ended.get("finishedAt")) < RECENT_SECONDS):
            found.append(
                finding(
                    resource, "RepeatedExits", [restarts, *last], ended.get("finishedAt"),
                    [f"Read the previous run's log: kubectl logs {where} -c {cname} --previous"],
                )
            )
        if waiting.get("reason") in IMAGE_PULL_REASONS:
            found.append(
                finding(
                    resource, str(waiting["reason"]), [f"image: {_text(container.get('image', ''))}", *said],
                    pod["metadata"].get("creationTimestamp"),
                    [
                        "Check that the image name and tag exist in the registry.",
                        f"Check the image pull secret and the node's access to the registry: {describe}",
                    ],
                )
            )

    if status.get("phase") == "Failed" and status.get("reason") == "Evicted":
        changed = {c.get("type"): c.get("lastTransitionTime") for c in status.get("conditions") or []}
        found.append(
            finding(
                f"pod/{name}", "Evicted", [f"message: {_text(status.get('message', 'none'))}"],
                # When it was evicted, not when the pod was created, which can be long before.
                changed.get("DisruptionTarget") or changed.get("Ready"),
                [f"Check the node's memory and disk pressure: {describe}"],
            )
        )

    if status.get("phase") == "Pending" and not any(f.condition in IMAGE_PULL_REASONS for f in found):
        scheduled: dict[str, Any] = next(
            (c for c in status.get("conditions") or [] if c.get("type") == "PodScheduled"), {}
        )
        if scheduled.get("status") == "False":
            found.append(
                finding(
                    f"pod/{name}", "Unschedulable",
                    [f"{_text(scheduled.get('reason', 'unknown'))}: {_text(scheduled.get('message', ''))}"],
                    scheduled.get("lastTransitionTime"),
                    [
                        f"Read the scheduler's message: {describe}",
                        "Compare the pod's requests, node selector, tolerations and volume claims with the "
                        "nodes: kubectl describe nodes",
                    ],
                )
            )
        elif _age(pod["metadata"].get("creationTimestamp")) >= PENDING_SECONDS:
            reasons = [
                f"container {_text(c.get('name', ''))} is waiting: {_text(c['state']['waiting'].get('reason', 'unknown'))}"
                for c in statuses
                if (c.get("state") or {}).get("waiting")
            ]
            found.append(
                finding(
                    f"pod/{name}", "Pending", reasons or ["the pod has not started"],
                    pod["metadata"].get("creationTimestamp"),
                    [f"See what the pod is waiting for: {describe}"],
                )
            )
    return found
