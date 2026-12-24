"""The restricted check that guards the chart and the manifests has to catch what a cluster refuses."""

import copy
from collections.abc import Callable
from typing import Any

import pytest
from pod_security import pod_specs, restricted_violations

Pod = dict[str, Any]

GOOD: Pod = {
    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
    "containers": [
        {
            "name": "app",
            "securityContext": {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}},
        }
    ],
    "volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "data"}}],
}


def _pod_document(pod: Pod) -> dict[str, Any]:
    return {"kind": "Pod", "metadata": {"name": "p"}, "spec": pod}


def _set(path: str, value: Any) -> Callable[[Pod], None]:
    """Set a dotted path, where "app" is the container."""

    def change(pod: Pod) -> None:
        *parents, last = path.split(".")
        node: Any = pod
        for name in parents:
            node = node["containers"][0] if name == "app" else node.setdefault(name, {})
        node[last] = value

    return change


def test_a_restricted_pod_passes():
    assert restricted_violations([_pod_document(GOOD)]) == []


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (_set("hostNetwork", True), "hostNetwork"),
        (_set("hostPID", True), "hostPID"),
        (_set("hostIPC", True), "hostIPC"),
        (_set("volumes", [{"name": "v", "hostPath": {"path": "/"}}]), "volume v: hostPath"),
        (_set("volumes", [{"name": "v", "nfs": {"server": "s"}}]), "volume v: nfs"),
        (_set("securityContext.runAsUser", 0), "pod: runAsUser is 0"),
        (_set("securityContext.runAsNonRoot", None), "app: runAsNonRoot is not true"),
        (_set("securityContext.seccompProfile", None), "app: no seccompProfile"),
        (_set("securityContext.sysctls", [{"name": "kernel.msgmax"}]), "sysctl kernel.msgmax"),
        (_set("app.securityContext.runAsUser", 0), "app: runAsUser is 0"),
        (_set("app.securityContext.runAsNonRoot", False), "app: runAsNonRoot is not true"),
        (_set("app.securityContext.privileged", True), "app: privileged"),
        (_set("app.securityContext.allowPrivilegeEscalation", None), "app: allowPrivilegeEscalation is not false"),
        (_set("app.securityContext.capabilities", {}), "app: capabilities do not drop ALL"),
        (_set("app.securityContext.capabilities.add", ["CHOWN"]), "app: capabilities add CHOWN"),
        (_set("app.securityContext.seccompProfile", {"type": "Unconfined"}), "app: seccompProfile is Unconfined"),
        (_set("app.securityContext.appArmorProfile", {"type": "Unconfined"}), "app: appArmorProfile is Unconfined"),
        (_set("app.securityContext.seLinuxOptions", {"type": "spc_t"}), "app: seLinuxOptions are not allowed"),
        (_set("app.securityContext.windowsOptions", {"hostProcess": True}), "app: hostProcess is on"),
        (_set("app.securityContext.procMount", "Unmasked"), "app: procMount is not Default"),
        (_set("app.ports", [{"containerPort": 80, "hostPort": 80}]), "app: hostPort"),
        (_set("app.livenessProbe", {"httpGet": {"host": "10.0.0.1"}}), "app: livenessProbe names a host"),
        (_set("app.lifecycle", {"preStop": {"httpGet": {"host": "10.0.0.1"}}}), "app: lifecycle hook names a host"),
    ],
)
def test_each_rule_is_enforced(change, problem):
    pod = copy.deepcopy(GOOD)
    change(pod)

    assert f"Pod/p: {problem}" in restricted_violations([_pod_document(pod)])


@pytest.mark.parametrize("key", ["initContainers", "ephemeralContainers"])
def test_every_kind_of_container_is_checked(key):
    pod = {**copy.deepcopy(GOOD), key: [{"name": "extra"}]}

    assert "Pod/p: extra: capabilities do not drop ALL" in restricted_violations([_pod_document(pod)])


APPARMOR = "container.apparmor.security.beta.kubernetes.io/app"


@pytest.mark.parametrize("kind", ["Pod", "Deployment", "CronJob"])
def test_the_older_apparmor_annotation_is_checked_wherever_the_pod_is(kind):
    def violations(profile: str) -> list[str]:
        template = {"metadata": {"annotations": {APPARMOR: profile}}, "spec": GOOD}
        documents = {
            "Pod": {**template, "metadata": {**template["metadata"], "name": "p"}},
            "Deployment": {"metadata": {"name": "p"}, "spec": {"template": template}},
            "CronJob": {"metadata": {"name": "p"}, "spec": {"jobTemplate": {"spec": {"template": template}}}},
        }
        return restricted_violations([{"kind": kind, **documents[kind]}])

    assert violations("unconfined") == [f"{kind}/p: annotation {APPARMOR}: unconfined"]
    assert violations("runtime/default") == violations("localhost/aegis") == violations("") == []


def test_the_sysctls_of_the_targeted_version_are_allowed():
    pod = copy.deepcopy(GOOD)
    names = ("net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem", "net.ipv4.tcp_notsent_lowat")
    pod["securityContext"]["sysctls"] = [{"name": name, "value": "1"} for name in names]

    assert restricted_violations([_pod_document(pod)]) == []


def test_pods_are_found_inside_any_kind_of_workload():
    bare = {"containers": [{"name": "app"}]}
    cronjob = {"spec": {"jobTemplate": {"spec": {"template": {"spec": bare}}}}}

    assert list(pod_specs(cronjob)) == [bare]
    assert list(pod_specs({"items": [_pod_document(bare), {"spec": {"template": {"spec": bare}}}]})) == [bare, bare]
