"""Kubernetes remediation: three allowlisted actions on one Deployment through the API server.

Aegis talks to the Kubernetes API with plain HTTP and its pod's ServiceAccount token, so no
client library, kubectl or shell is involved and the surface is exactly the calls below:

- restart_deployment: add a restart annotation to the pod template (what `kubectl rollout restart` does);
- scale_deployment: set the replica count through the scale subresource, within the configured bounds;
- rollback_deployment: put the previous revision's pod template back (what `kubectl rollout undo` does).

Each call names a namespace and a Deployment taken from the catalog, never from a request, and
the namespace must be one of AEGIS_KUBERNETES_NAMESPACES. RBAC (deploy/k8s/remediation and the
Helm chart's kubernetesRemediation values) grants the ServiceAccount the same few verbs in those
namespaces only, so a bug here still cannot reach further than the Role does.
"""

from __future__ import annotations

import copy
import json
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from collections.abc import Mapping

    from aegis.catalog import KubernetesSpec
    from aegis.settings import Settings

RESTART_ANNOTATION = "kubectl.kubernetes.io/restartedAt"
# Written on the Deployment by a rollback: the idempotency key of the approval that rolled it back.
ROLLBACK_ANNOTATION = "aegis-rollback-key"
REVISION_ANNOTATION = "deployment.kubernetes.io/revision"
POD_TEMPLATE_HASH_LABEL = "pod-template-hash"
CONNECT_TIMEOUT_SECONDS = 2.0

MERGE_PATCH = "application/merge-patch+json"
STRATEGIC_MERGE_PATCH = "application/strategic-merge-patch+json"
JSON_PATCH = "application/json-patch+json"


class KubernetesRefusedError(ValueError):
    """Aegis decided not to send a change: the cluster's state does not allow the action.

    Nothing was applied, and repeating the request would not help.
    """


@dataclass(frozen=True)
class KubernetesScope:
    """What Kubernetes remediation may touch: catalog targets, within these namespaces and bounds."""

    targets: Mapping[str, KubernetesSpec]
    namespaces: frozenset[str]
    min_replicas: int
    max_replicas: int


class KubernetesClient:
    """The API server calls behind the three actions. Every method is safe to repeat."""

    def __init__(self, settings: Settings, *, transport: httpx.BaseTransport | None = None):
        self._token_file = Path(settings.kubernetes_token_file)
        verify: ssl.SSLContext | bool = True
        if transport is None and settings.kubernetes_api_url.startswith("https://"):
            ca_file = settings.kubernetes_ca_file.strip()
            verify = ssl.create_default_context(cafile=ca_file or None)
        self._client = httpx.Client(
            base_url=settings.kubernetes_api_url.rstrip("/"),
            timeout=httpx.Timeout(float(settings.remediation_timeout_seconds), connect=CONNECT_TIMEOUT_SECONDS),
            verify=verify,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    @staticmethod
    def deployment_path(spec: KubernetesSpec) -> str:
        return f"/apis/apps/v1/namespaces/{spec.namespace}/deployments/{spec.deployment}"

    def restart(self, spec: KubernetesSpec, restarted_at: str) -> dict[str, Any]:
        """Roll the pods by changing an annotation on the pod template."""
        patch = {"spec": {"template": {"metadata": {"annotations": {RESTART_ANNOTATION: restarted_at}}}}}
        self._send("PATCH", self.deployment_path(spec), patch, STRATEGIC_MERGE_PATCH)
        return {"namespace": spec.namespace, "deployment": spec.deployment, "restarted_at": restarted_at}

    def scale(self, spec: KubernetesSpec, replicas: int) -> dict[str, Any]:
        """Set the replica count; asking for the current count changes nothing."""
        self._send("PATCH", f"{self.deployment_path(spec)}/scale", {"spec": {"replicas": replicas}}, MERGE_PATCH)
        return {"namespace": spec.namespace, "deployment": spec.deployment, "replicas": replicas}

    def rollback(self, spec: KubernetesSpec, key: str) -> dict[str, Any]:
        """Put the previous revision's pod template back, once per approval.

        Rolling back is not declarative ("previous" changes after it ran), so the approval's
        idempotency key is stamped on the Deployment in the same patch. A repeat that finds its
        own key knows the rollback already happened, and the patch also asserts the revision it
        planned from, so a rollout that started meanwhile is not overwritten.
        """
        path = self.deployment_path(spec)
        deployment = self._send("GET", path)
        annotations = deployment["metadata"].get("annotations") or {}
        done = {"namespace": spec.namespace, "deployment": spec.deployment}
        if annotations.get(ROLLBACK_ANNOTATION) == key:
            return {**done, "already_rolled_back": True}
        current = _revision(annotations)
        if current is None:
            raise KubernetesRefusedError("the deployment has no revision history to roll back to")
        previous = self._previous_template(spec, deployment, current)
        patch = [
            {"op": "test", "path": f"/metadata/annotations/{_pointer(REVISION_ANNOTATION)}", "value": str(current)},
            {"op": "replace", "path": "/spec/template", "value": previous["template"]},
            {"op": "add", "path": f"/metadata/annotations/{_pointer(ROLLBACK_ANNOTATION)}", "value": key},
        ]
        self._send("PATCH", path, patch, JSON_PATCH)
        return {**done, "from_revision": current, "to_revision": previous["revision"]}

    def _previous_template(self, spec: KubernetesSpec, deployment: dict[str, Any], current: int) -> dict[str, Any]:
        """The pod template of the newest revision older than `current`, among this Deployment's ReplicaSets."""
        labels = (deployment["spec"].get("selector") or {}).get("matchLabels") or {}
        if not labels:
            raise KubernetesRefusedError("the deployment has no matchLabels selector to find its revisions")
        selector = ",".join(f"{name}={value}" for name, value in sorted(labels.items()))
        listing = self._send(
            "GET",
            f"/apis/apps/v1/namespaces/{spec.namespace}/replicasets",
            params={"labelSelector": selector},
        )
        uid = deployment["metadata"]["uid"]
        older: dict[int, dict[str, Any]] = {}
        for replica_set in listing.get("items", []):
            owned = any(owner.get("uid") == uid for owner in replica_set["metadata"].get("ownerReferences", []))
            revision = _revision(replica_set["metadata"].get("annotations") or {})
            if owned and revision is not None and revision < current:
                older[revision] = replica_set
        if not older:
            raise KubernetesRefusedError("the deployment has no previous revision to roll back to")
        revision = max(older)
        template = copy.deepcopy(older[revision]["spec"]["template"])
        # The ReplicaSet's own hash label would stop the Deployment from adopting the template.
        (template.get("metadata", {}).get("labels") or {}).pop(POD_TEMPLATE_HASH_LABEL, None)
        return {"revision": revision, "template": template}

    def _send(
        self,
        method: str,
        path: str,
        body: Any = None,
        content_type: str | None = None,
        *,
        params: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        """One authenticated API call. An HTTP error status raises httpx.HTTPStatusError."""
        try:
            token = self._token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise KubernetesRefusedError(f"cannot read the ServiceAccount token ({exc.strerror or 'unreadable'})") from exc
        if not token:
            raise KubernetesRefusedError("the ServiceAccount token file is empty")
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        response = self._client.request(
            method, path, params=params, headers=headers, content=None if body is None else json.dumps(body, separators=(",", ":"))
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise KubernetesRefusedError("the API server answered with something other than an object")
        return data


def _revision(annotations: Mapping[str, str]) -> int | None:
    try:
        return int(annotations[REVISION_ANNOTATION])
    except (KeyError, ValueError):
        return None


def _pointer(key: str) -> str:
    """Escape an annotation key as one JSON Pointer segment."""
    return key.replace("~", "~0").replace("/", "~1")
