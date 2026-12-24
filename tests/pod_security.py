"""The "restricted" Pod Security Standard as a check on manifests, for Linux pods.

https://kubernetes.io/docs/concepts/security/pod-security-standards/, as Kubernetes 1.37 enforces it
(older versions allow fewer sysctls). A cluster applies it to pods;
this finds the pod inside any document (Deployment, CronJob, a Helm hook or test Pod, ...), so a
workload of a kind nobody thought of is checked too.
"""

from collections.abc import Iterator
from typing import Any

CONTAINER_LISTS = ("initContainers", "containers", "ephemeralContainers")
VOLUME_TYPES = {
    "configMap",
    "csi",
    "downwardAPI",
    "emptyDir",
    "ephemeral",
    "image",  # missing from the page above, but the admission code allows it
    "persistentVolumeClaim",
    "projected",
    "secret",
}
SAFE_SYSCTLS = {
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.ping_group_range",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_notsent_lowat",
    "net.ipv4.tcp_rmem",
    "net.ipv4.tcp_slow_start_after_idle",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.tcp_wmem",
}
SELINUX_TYPES = {None, "", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"}


APPARMOR_ANNOTATION = "container.apparmor.security.beta.kubernetes.io/"


def _pods(node: Any, metadata: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any]]]:
    """Every pod in a document as (metadata, spec): any mapping that has a list of containers.

    `metadata` is what stands next to `node`; the pod's own is next to its spec.
    """
    if isinstance(node, dict):
        if isinstance(node.get("containers"), list):
            yield metadata, node
        for value in node.values():
            yield from _pods(value, node.get("metadata") or {})
    elif isinstance(node, list):
        for value in node:
            yield from _pods(value, metadata)


def pod_specs(node: Any) -> Iterator[dict[str, Any]]:
    """Every pod spec in a document."""
    for _, spec in _pods(node, {}):
        yield spec


def _context_problems(context: dict[str, Any]) -> Iterator[str]:
    """Rules that hold for a pod's securityContext and for a container's."""
    if context.get("runAsUser") == 0:
        yield "runAsUser is 0"
    if context.get("runAsNonRoot") is False:
        yield "runAsNonRoot is false"
    if (context.get("seccompProfile") or {}).get("type") == "Unconfined":
        yield "seccompProfile is Unconfined"
    if (context.get("appArmorProfile") or {}).get("type") == "Unconfined":
        yield "appArmorProfile is Unconfined"
    if (context.get("windowsOptions") or {}).get("hostProcess"):
        yield "hostProcess is on"
    selinux = context.get("seLinuxOptions") or {}
    if selinux.get("type") not in SELINUX_TYPES or selinux.get("user") or selinux.get("role"):
        yield "seLinuxOptions are not allowed"


def _container_problems(container: dict[str, Any], pod_context: dict[str, Any]) -> Iterator[str]:
    context = container.get("securityContext") or {}
    yield from _context_problems(context)
    if context.get("privileged"):
        yield "privileged"
    if context.get("allowPrivilegeEscalation") is not False:
        yield "allowPrivilegeEscalation is not false"
    capabilities = context.get("capabilities") or {}
    if "ALL" not in (capabilities.get("drop") or []):
        yield "capabilities do not drop ALL"
    if added := set(capabilities.get("add") or []) - {"NET_BIND_SERVICE"}:
        yield f"capabilities add {', '.join(sorted(added))}"
    if context.get("procMount") not in (None, "Default"):
        yield "procMount is not Default"
    if context.get("runAsNonRoot", pod_context.get("runAsNonRoot")) is not True:
        yield "runAsNonRoot is not true"
    seccomp = context.get("seccompProfile") or pod_context.get("seccompProfile") or {}
    if seccomp.get("type") not in ("RuntimeDefault", "Localhost"):
        yield "no seccompProfile"
    if any(port.get("hostPort") for port in container.get("ports") or []):
        yield "hostPort"
    for hook in (container.get("lifecycle") or {}).values():
        if any((hook.get(kind) or {}).get("host") for kind in ("httpGet", "tcpSocket")):
            yield "lifecycle hook names a host"
    for probe in ("livenessProbe", "readinessProbe", "startupProbe"):
        handler = container.get(probe) or {}
        if any((handler.get(kind) or {}).get("host") for kind in ("httpGet", "tcpSocket")):
            yield f"{probe} names a host"


def _pod_problems(metadata: dict[str, Any], pod: dict[str, Any]) -> Iterator[str]:
    for name, profile in (metadata.get("annotations") or {}).items():
        allowed = profile in ("", "runtime/default") or profile.startswith("localhost/")
        if name.startswith(APPARMOR_ANNOTATION) and not allowed:
            yield f"annotation {name}: {profile}"
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if pod.get(field):
            yield field
    context = pod.get("securityContext") or {}
    for problem in _context_problems(context):
        yield f"pod: {problem}"
    for sysctl in context.get("sysctls") or []:
        if sysctl["name"] not in SAFE_SYSCTLS:
            yield f"sysctl {sysctl['name']}"
    for volume in pod.get("volumes") or []:
        for kind in set(volume) - {"name"} - VOLUME_TYPES:
            yield f"volume {volume['name']}: {kind}"
    for key in CONTAINER_LISTS:
        for container in pod.get(key) or []:
            for problem in _container_problems(container, context):
                yield f"{container['name']}: {problem}"


def restricted_violations(documents: list[dict[str, Any]]) -> list[str]:
    """What the "restricted" standard would refuse, as "Kind/name: container: problem"."""
    return [
        f"{document['kind']}/{document['metadata']['name']}: {problem}"
        for document in documents
        for metadata, pod in _pods(document, {})
        for problem in _pod_problems(metadata, pod)
    ]
