"""The Kubernetes manifests are part of the release contract, so they are tested like code."""

import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml
from pod_security import pod_specs, restricted_violations

from aegis.settings import Settings

ROOT = Path(__file__).resolve().parent.parent
K8S_DIR = ROOT / "deploy/k8s"
MANIFEST_DIR = K8S_DIR / "base"
KUSTOMIZATION = yaml.safe_load((MANIFEST_DIR / "kustomization.yaml").read_text())
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
DOCUMENTS = [
    document
    for path in sorted(MANIFEST_DIR.glob("*.yaml"))
    if path.name != "kustomization.yaml"
    for document in yaml.safe_load_all(path.read_text())
    if document
]
STAGING_DIR = K8S_DIR / "overlays/staging"
STAGING = yaml.safe_load((STAGING_DIR / "kustomization.yaml").read_text())
PRODUCTION_DIR = K8S_DIR / "overlays/production"
PRODUCTION = yaml.safe_load((PRODUCTION_DIR / "kustomization.yaml").read_text())
MONITORING = yaml.safe_load((K8S_DIR / "monitoring/base/servicemonitor.yaml").read_text())
MONITORING_KUSTOMIZATION = yaml.safe_load((K8S_DIR / "monitoring/kustomization.yaml").read_text())
STAGING_MONITORING = yaml.safe_load(
    (K8S_DIR / "monitoring/overlays/staging/kustomization.yaml").read_text()
)


def _documents(kind: str) -> list[dict]:
    return [document for document in DOCUMENTS if document["kind"] == kind]


def _deployment(component: str) -> dict:
    return next(
        document
        for document in _documents("Deployment")
        if document["metadata"]["labels"]["app.kubernetes.io/component"] == component
    )


def _containers(document: dict) -> list[dict]:
    return document["spec"]["template"]["spec"]["containers"]


def _patch(name: str) -> dict:
    return yaml.safe_load((STAGING_DIR / name).read_text())


def _production_patch(name: str) -> dict:
    return yaml.safe_load((PRODUCTION_DIR / name).read_text())


def test_kustomize_applies_exactly_the_manifests_in_the_directory():
    resources = set(KUSTOMIZATION["resources"])

    assert {f"{path.name}" for path in MANIFEST_DIR.glob("*.yaml")} - {"kustomization.yaml"} == resources


def test_the_namespace_is_applied_by_the_transformer():
    # No Namespace object in the base, so an overlay can target its own namespace.
    assert KUSTOMIZATION["namespace"] == "aegis"
    assert _documents("Namespace") == []
    assert all("namespace" not in document["metadata"] for document in DOCUMENTS)


def test_the_image_tag_matches_the_package_version():
    assert KUSTOMIZATION["images"] == [
        {
            "name": "ghcr.io/underratedgitter/aegis",
            "newTag": PYPROJECT["project"]["version"],
        }
    ]
    for deployment in _documents("Deployment"):
        for container in _containers(deployment):
            assert container["image"] == "ghcr.io/underratedgitter/aegis"


def test_the_control_plane_runs_exactly_one_replica():
    # A second replica would evaluate the same signals and write the same SQLite file.
    control = _deployment("control")

    assert control["spec"]["replicas"] == 1
    assert control["spec"]["strategy"]["type"] == "Recreate"


def test_the_control_plane_keeps_its_database_on_a_claim():
    control = _deployment("control")
    mounts = {mount["name"]: mount["mountPath"] for mount in _containers(control)[0]["volumeMounts"]}
    volumes = {volume["name"]: volume for volume in control["spec"]["template"]["spec"]["volumes"]}

    assert mounts["data"] == "/data"
    assert volumes["data"]["persistentVolumeClaim"]["claimName"] == "aegis-data"
    claims = _documents("PersistentVolumeClaim")
    assert {claim["metadata"]["name"] for claim in claims} == {"aegis-data", "aegis-backups"}
    assert all(claim["spec"]["accessModes"] == ["ReadWriteOnce"] for claim in claims)


def test_probes_run_in_the_container_and_use_loopback():
    # A kubelet httpGet probe runs from the node; host 127.0.0.1 would hit the node
    # loopback, and the default pod IP would be rejected as an unknown Host header.
    for component in ("control", "checkout", "inventory"):
        container = _containers(_deployment(component))[0]
        readiness = " ".join(container["readinessProbe"]["exec"]["command"])
        liveness = " ".join(container["livenessProbe"]["exec"]["command"])

        assert "http://127.0.0.1:8000/readyz" in readiness
        assert "http://127.0.0.1:8000/healthz" in liveness
        assert "raise_for_status()" in readiness
        assert "httpGet" not in container["readinessProbe"]
        assert "httpGet" not in container["livenessProbe"]


def test_every_container_is_hardened_like_the_compose_stack():
    for deployment in _documents("Deployment"):
        pod = deployment["spec"]["template"]["spec"]
        assert pod["securityContext"]["runAsNonRoot"] is True
        assert pod["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
        for container in _containers(deployment):
            assert container["securityContext"]["allowPrivilegeEscalation"] is False
            assert container["securityContext"]["readOnlyRootFilesystem"] is True
            assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
            assert container["resources"]["limits"]["memory"].endswith("i")


def test_no_pod_mounts_a_service_account_token():
    # Nothing in Aegis calls the Kubernetes API, so a stolen token would only be a liability.
    cronjob = next(iter(_documents("CronJob")))
    pods = [d["spec"]["template"]["spec"] for d in _documents("Deployment")]
    pods.append(cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"])

    assert len(pods) == 4
    assert all(pod["automountServiceAccountToken"] is False for pod in pods)


def test_the_optional_network_policy_admits_only_the_http_port():
    kustomization = yaml.safe_load((K8S_DIR / "networkpolicy/kustomization.yaml").read_text())
    policy = yaml.safe_load((K8S_DIR / "networkpolicy/networkpolicy.yaml").read_text())

    # Optional: the base the smoke test applies must not carry it.
    assert not _documents("NetworkPolicy")
    assert kustomization["resources"] == ["networkpolicy.yaml"]
    assert kustomization["namespace"] == KUSTOMIZATION["namespace"]
    assert policy["spec"]["policyTypes"] == ["Ingress"]
    [rule] = policy["spec"]["ingress"]
    assert rule["ports"] == [{"protocol": "TCP", "port": 8000}]
    # Everything the policy selects is an Aegis pod, and each of them is reachable by the others.
    assert {"podSelector": {}} in rule["from"]
    selected = policy["spec"]["podSelector"]["matchLabels"]
    for deployment in _documents("Deployment"):
        assert selected.items() <= deployment["spec"]["template"]["metadata"]["labels"].items()


def test_the_control_plane_gets_a_writable_log_and_tmp_volume():
    control = _deployment("control")
    volumes = {volume["name"] for volume in control["spec"]["template"]["spec"]["volumes"]}
    mounts = {mount["name"] for mount in _containers(control)[0]["volumeMounts"]}

    assert {"logs", "tmp"} <= volumes
    assert {"logs", "tmp"} <= mounts


def test_the_commented_ai_gateway_settings_and_mount_work_once_uncommented():
    def uncommented(name: str) -> list[dict]:
        text = (MANIFEST_DIR / name).read_text()
        pattern = r"(?m)^( *)# (OPENAI_BASE_URL:|AEGIS_OPENAI_CA_FILE:|- name: openai-ca|  (?: *)(?:mountPath|readOnly|configMap|name): ?)"
        return [document for document in yaml.safe_load_all(re.sub(pattern, r"\1\2", text)) if document]

    config = uncommented("configmap.yaml")[0]["data"]
    pod = next(d for d in uncommented("control-plane.yaml") if d["kind"] == "Deployment")["spec"]["template"]["spec"]
    mount = pod["containers"][0]["volumeMounts"][-1]

    assert mount == {"name": "openai-ca", "mountPath": "/etc/aegis/openai-ca", "readOnly": True}
    assert pod["volumes"][-1] == {"name": "openai-ca", "configMap": {"name": "aegis-openai-ca"}}
    assert config["AEGIS_OPENAI_CA_FILE"] == f"{mount['mountPath']}/ca.crt"
    assert Settings(openai_base_url=config["OPENAI_BASE_URL"]).openai_address == "https://ai-gateway.example.com/v1"


def _secret_refs(deployment: dict) -> set[str]:
    sources = _containers(deployment)[0]["envFrom"]
    return {source["secretRef"]["name"] for source in sources if "secretRef" in source}


def test_credentials_come_from_a_secret_that_is_not_committed():
    assert _documents("Secret") == []
    # The control plane holds the admin key and the key it sends to services.
    assert _secret_refs(_deployment("control")) == {"aegis-secrets", "aegis-service-secrets"}
    # The demo services hold only the service key: never the control plane's admin key.
    for component in ("checkout", "inventory"):
        assert _secret_refs(_deployment(component)) == {"aegis-service-secrets"}

    config = next(iter(_documents("ConfigMap")))["data"]
    assert "AEGIS_API_KEY" not in config
    assert "AEGIS_SERVICE_KEY" not in config


def test_the_ingress_terminates_tls_for_the_allowed_host():
    ingress = next(iter(_documents("Ingress")))
    host = ingress["spec"]["rules"][0]["host"]
    config = next(iter(_documents("ConfigMap")))["data"]

    assert ingress["spec"]["tls"] == [{"hosts": [host], "secretName": "aegis-tls"}]
    assert ingress["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]["name"] == "control"
    assert config["AEGIS_ALLOWED_HOSTS"] == host


def test_every_service_exposes_a_named_http_port_for_scraping():
    services = _documents("Service")

    assert {service["metadata"]["name"] for service in services} == {"control", "checkout", "inventory"}
    for service in services:
        assert [port["name"] for port in service["spec"]["ports"]] == ["http"]


OWNERSHIP_DIR = K8S_DIR / "fix-ownership"


def _ownership(name: str) -> dict:
    return yaml.safe_load((OWNERSHIP_DIR / name).read_text())


def test_the_ownership_component_prepares_the_data_claim_before_starting():
    control = _ownership("control-plane-patch.yaml")
    init = control["spec"]["template"]["spec"]["initContainers"]
    assert control["metadata"]["name"] == _deployment("control")["metadata"]["name"]

    assert [container["name"] for container in init] == ["fix-data-ownership"]
    assert init[0]["command"] == ["chown", "-R", "10001:10001", "/data"]
    assert init[0]["securityContext"]["capabilities"] == {"drop": ["ALL"], "add": ["CHOWN"]}
    assert init[0]["securityContext"]["readOnlyRootFilesystem"] is True
    assert init[0]["volumeMounts"] == [{"name": "data", "mountPath": "/data"}]


def test_demo_services_write_logs_to_the_mounted_directory():
    # The image's root filesystem is read-only, so the default ./logs cannot be created.
    for component in ("checkout", "inventory"):
        env = {
            entry["name"]: entry["value"]
            for entry in _containers(_deployment(component))[0]["env"]
        }

        assert env["LOG_PATH"] == f"/var/log/aegis/{component}.jsonl"


def test_the_checkout_service_points_at_the_inventory_service():
    checkout = _containers(_deployment("checkout"))[0]
    env = {entry["name"]: entry["value"] for entry in checkout["env"]}

    assert env["SERVICE_NAME"] == "checkout"
    assert env["DEPENDENCY_URL"] == "http://inventory:8000"


def test_the_service_monitor_scrapes_every_aegis_service():
    assert MONITORING["kind"] == "ServiceMonitor"
    assert MONITORING_KUSTOMIZATION["namespace"] == "aegis"
    assert MONITORING["spec"]["selector"]["matchLabels"] == {"app.kubernetes.io/name": "aegis"}
    assert MONITORING["spec"]["endpoints"] == [
        {"port": "http", "path": "/metrics", "interval": "15s", "scrapeTimeout": "10s"}
    ]
    for service in _documents("Service"):
        assert service["metadata"]["labels"]["app.kubernetes.io/name"] == "aegis"


def test_the_staging_service_monitor_targets_the_staging_namespace():
    assert STAGING_MONITORING["namespace"] == "aegis-staging"
    assert STAGING_MONITORING["resources"] == ["../../base"]


def test_the_staging_overlay_derives_from_the_base_in_its_own_namespace():
    assert STAGING["namespace"] == "aegis-staging"
    assert STAGING["resources"] == ["../../base"]
    assert STAGING["patches"] == [
        {"path": "configmap-patch.yaml"},
        {"path": "pvc-patch.yaml"},
        {"path": "ingress-patch.yaml"},
    ]


def test_the_staging_patches_agree_on_the_host_and_stay_safe():
    config = _patch("configmap-patch.yaml")["data"]
    ingress = _patch("ingress-patch.yaml")["spec"]
    host = ingress["rules"][0]["host"]

    assert config["AEGIS_ALLOWED_HOSTS"] == host
    assert ingress["tls"] == [{"hosts": [host], "secretName": "aegis-staging-tls"}]
    assert config["AEGIS_REMEDIATION_DRY_RUN"] == "true"
    assert _patch("pvc-patch.yaml")["spec"]["resources"]["requests"]["storage"] == "512Mi"


def test_the_production_overlay_derives_from_the_base_in_the_release_namespace():
    assert PRODUCTION["namespace"] == "aegis"
    assert PRODUCTION["resources"] == ["../../base"]
    assert PRODUCTION["patches"] == [
        {"path": "configmap-patch.yaml"},
        {"path": "pvc-patch.yaml"},
        {"path": "backup-pvc-patch.yaml"},
        {"path": "ingress-patch.yaml"},
        {"path": "resources-patch.yaml"},
    ]


def test_the_production_patches_agree_on_the_host_and_keep_real_remediation():
    config = _production_patch("configmap-patch.yaml")["data"]
    ingress = _production_patch("ingress-patch.yaml")["spec"]
    host = ingress["rules"][0]["host"]

    assert config["AEGIS_ALLOWED_HOSTS"] == host
    assert ingress["tls"] == [{"hosts": [host], "secretName": "aegis-tls"}]
    assert ingress["rules"][0]["http"]["paths"][0]["backend"]["service"]["name"] == "control"
    assert config["AEGIS_RETENTION_DAYS"] == "90"
    assert config["AEGIS_REMEDIATION_DRY_RUN"] == "false"
    assert _production_patch("pvc-patch.yaml")["spec"]["resources"]["requests"]["storage"] == "2Gi"


def test_the_production_overlay_raises_the_control_plane_allocation():
    documents = [
        document
        for document in yaml.safe_load_all((PRODUCTION_DIR / "resources-patch.yaml").read_text())
        if document
    ]
    control = next(document for document in documents if document["metadata"]["name"] == "control")
    resources = control["spec"]["template"]["spec"]["containers"][0]["resources"]

    assert resources["limits"]["memory"] == "1Gi"
    assert {document["kind"] for document in documents} == {"Deployment"}


def _backup_pod() -> dict:
    return _documents("CronJob")[0]["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def test_a_scheduled_job_backs_up_to_a_claim_separate_from_the_data():
    cron = _documents("CronJob")
    assert [job["metadata"]["name"] for job in cron] == ["backup"]
    pod = _backup_pod()
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    mounts = {mount["name"]: mount for mount in pod["containers"][0]["volumeMounts"]}

    claims = {
        name: volume["persistentVolumeClaim"]["claimName"]
        for name, volume in volumes.items()
        if "persistentVolumeClaim" in volume
    }
    assert claims == {"data": "aegis-data", "backups": "aegis-backups"}
    assert mounts["data"]["mountPath"] == "/data"
    assert mounts["backups"]["mountPath"] == "/backups"
    # A WAL reader creates the -shm file, so the data claim cannot be mounted read-only.
    assert not mounts["data"].get("readOnly")


def test_the_backup_job_uses_the_application_entrypoint_and_prunes_afterwards():
    container = _backup_pod()["containers"][0]
    script = container["command"][-1]
    env = {entry["name"]: entry["value"] for entry in container["env"]}

    assert "python -m aegis.backup_main \"/backups/aegis-" in script
    assert script.index("backup_main") < script.index("-delete")
    assert env["BACKUP_RETENTION_DAYS"].isdigit()
    assert "$BACKUP_RETENTION_DAYS" in script


def test_the_backup_job_cannot_stack_and_runs_beside_the_control_plane():
    spec = _documents("CronJob")[0]["spec"]
    pod = _backup_pod()
    term = pod["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]

    assert spec["concurrencyPolicy"] == "Forbid"
    # The data claim is ReadWriteOnce: only the control plane's node can mount it.
    assert term["topologyKey"] == "kubernetes.io/hostname"
    assert term["labelSelector"]["matchLabels"] == _deployment("control")["spec"]["selector"]["matchLabels"]


def test_the_backup_job_is_hardened_like_the_other_workloads():
    pod = _backup_pod()
    container = pod["containers"][0]

    assert pod["securityContext"]["runAsNonRoot"] is True
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert container["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert container["securityContext"]["allowPrivilegeEscalation"] is False
    # No secret is needed to read the database.
    assert all("secretRef" not in source for source in container["envFrom"])
    assert "initContainers" not in pod


def test_the_ownership_component_prepares_the_backup_claim():
    backup = _ownership("backup-patch.yaml")
    [init] = backup["spec"]["jobTemplate"]["spec"]["template"]["spec"]["initContainers"]

    assert backup["metadata"]["name"] == _documents("CronJob")[0]["metadata"]["name"]
    assert init["command"] == ["chown", "-R", "10001:10001", "/backups"]
    assert init["securityContext"]["capabilities"] == {"drop": ["ALL"], "add": ["CHOWN"]}
    assert init["securityContext"]["readOnlyRootFilesystem"] is True
    assert init["volumeMounts"] == [{"name": "backups", "mountPath": "/backups"}]


def test_every_pod_in_the_base_is_restricted():
    """A namespace that enforces the "restricted" Pod Security Standard must accept all of them."""
    assert len([pod for document in DOCUMENTS for pod in pod_specs(document)]) == 4
    assert restricted_violations(DOCUMENTS) == []


def test_the_claims_stay_writable_through_the_volume_group():
    pods = [_deployment("control")["spec"]["template"]["spec"], _backup_pod()]

    assert [pod["securityContext"]["fsGroup"] for pod in pods] == [10001, 10001]


def test_nothing_shipped_switches_the_ownership_component_on():
    kustomizations = [yaml.safe_load(path.read_text()) for path in K8S_DIR.rglob("kustomization.yaml")]

    assert [k for k in kustomizations if k.get("components")] == []


needs_kubectl = pytest.mark.skipif(shutil.which("kubectl") is None, reason="kubectl is not installed")


def _build(directory: Path) -> list[dict]:
    """What `kubectl apply -k` would send; `kubectl kustomize` never contacts a cluster."""
    result = subprocess.run(
        ["kubectl", "kustomize", str(directory)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
    return [document for document in yaml.safe_load_all(result.stdout) if document]


@needs_kubectl
@pytest.mark.parametrize(
    "directory", ["base", "overlays/staging", "overlays/production", "remediation", "diagnostics"]
)
def test_every_pod_a_kustomization_builds_is_restricted(directory):
    documents = _build(K8S_DIR / directory)

    assert len([pod for document in documents for pod in pod_specs(document)]) == 4
    assert restricted_violations(documents) == []


@needs_kubectl
def test_the_ownership_component_works_on_an_overlay_and_uses_its_image(tmp_path):
    shutil.copytree(K8S_DIR, tmp_path / "k8s")
    own = tmp_path / "k8s/own"
    own.mkdir()
    (own / "kustomization.yaml").write_text(
        yaml.safe_dump(
            {
                "resources": ["../overlays/production"],
                "components": ["../fix-ownership"],
                "images": [{"name": "ghcr.io/underratedgitter/aegis", "newTag": "9.9.9"}],
            }
        )
    )

    documents = _build(own)
    inits = [init for d in documents for pod in pod_specs(d) for init in pod.get("initContainers", [])]

    assert {init["name"]: init["image"] for init in inits} == {
        "fix-data-ownership": "ghcr.io/underratedgitter/aegis:9.9.9",
        "fix-backup-ownership": "ghcr.io/underratedgitter/aegis:9.9.9",
    }
    assert {violation.split(": ")[1] for violation in restricted_violations(documents)} == {
        init["name"] for init in inits
    }


def test_the_optional_outgoing_rules_keep_dns_and_are_applied_on_their_own():
    kustomization = yaml.safe_load((K8S_DIR / "networkpolicy/egress/kustomization.yaml").read_text())
    policy = yaml.safe_load((K8S_DIR / "networkpolicy/egress/egress.yaml").read_text())["spec"]

    assert kustomization["resources"] == ["egress.yaml"]
    assert kustomization["namespace"] == KUSTOMIZATION["namespace"]
    assert policy["policyTypes"] == ["Egress"]
    assert {"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]} in policy["egress"]
    assert policy["podSelector"] == {"matchLabels": _deployment("control")["spec"]["selector"]["matchLabels"]}


def test_the_operations_guide_names_manifests_that_exist():
    guide = (ROOT / "docs/operations.md").read_text()
    paths = set(re.findall(r"deploy/k8s/[\w./-]+\.yaml", guide))

    assert paths
    assert [path for path in sorted(paths) if not (ROOT / path).exists()] == []


REMEDIATION_DIR = K8S_DIR / "remediation"


def _remediation(name: str) -> list[dict]:
    return [d for d in yaml.safe_load_all((REMEDIATION_DIR / name).read_text()) if d]


def test_the_remediation_overlay_is_the_only_thing_that_adds_a_service_account_token():
    kustomization = _remediation("kustomization.yaml")[0]
    [patch] = _remediation("control-plane-patch.yaml")
    [account] = _remediation("serviceaccount.yaml")
    pod = patch["spec"]["template"]["spec"]

    assert kustomization["resources"] == ["../base", "serviceaccount.yaml"]
    assert kustomization["namespace"] == KUSTOMIZATION["namespace"]
    assert [p["path"] for p in kustomization["patches"]] == ["control-plane-patch.yaml", "configmap-patch.yaml"]
    assert (patch["kind"], patch["metadata"]["name"]) == ("Deployment", "control")
    assert pod == {"serviceAccountName": account["metadata"]["name"], "automountServiceAccountToken": True}
    # The base itself, and every pod in it, stays without a token.
    assert not _documents("ServiceAccount")
    # The control plane names the default account, so that leaving an overlay really leaves its own.
    names = [d["spec"]["template"]["spec"].get("serviceAccountName") for d in _documents("Deployment")]
    assert sorted(names, key=str) == [None, None, "default"]


def test_the_remediation_settings_in_the_overlay_are_valid_and_start_with_no_allowed_action():
    [patch] = _remediation("configmap-patch.yaml")
    data = patch["data"]

    settings = Settings(
        kubernetes_enabled=data["AEGIS_KUBERNETES_ENABLED"] == "true",
        kubernetes_namespaces_raw=data["AEGIS_KUBERNETES_NAMESPACES"],
        kubernetes_min_replicas=int(data["AEGIS_KUBERNETES_MIN_REPLICAS"]),
        kubernetes_max_replicas=int(data["AEGIS_KUBERNETES_MAX_REPLICAS"]),
    )

    assert patch["metadata"]["name"] == _documents("ConfigMap")[0]["metadata"]["name"]
    assert settings.kubernetes_scope is not None
    assert not [pair for pair in settings.remediation_allowed_actions if pair[1].endswith("_deployment")]
    assert "AEGIS_REMEDIATION_ALLOWED_ACTIONS" not in data


def test_the_remediation_role_is_namespaced_and_grants_only_what_the_three_actions_use():
    role, binding = _remediation("target-namespace/role.yaml")

    assert (role["kind"], binding["kind"]) == ("Role", "RoleBinding")  # never a ClusterRole
    assert role["metadata"]["namespace"] == binding["metadata"]["namespace"]
    assert {(rule["resources"][0], tuple(rule["verbs"])) for rule in role["rules"]} == {
        ("deployments", ("get", "patch")),
        ("deployments/scale", ("patch",)),
        ("replicasets", ("list",)),
    }
    assert all(rule["apiGroups"] == ["apps"] for rule in role["rules"])
    assert binding["roleRef"]["name"] == role["metadata"]["name"]
    [subject] = binding["subjects"]
    assert subject == {
        "kind": "ServiceAccount",
        "name": _remediation("serviceaccount.yaml")[0]["metadata"]["name"],
        "namespace": KUSTOMIZATION["namespace"],
    }


DIAGNOSTICS_DIR = K8S_DIR / "diagnostics"


def test_the_diagnostics_role_is_namespaced_and_only_reads():
    documents = yaml.safe_load_all((DIAGNOSTICS_DIR / "target-namespace/role.yaml").read_text())
    role, binding = [document for document in documents if document]

    assert (role["kind"], binding["kind"]) == ("Role", "RoleBinding")
    assert role["metadata"]["namespace"] == binding["metadata"]["namespace"]
    assert {(resource, tuple(rule["verbs"])) for rule in role["rules"] for resource in rule["resources"]} == {
        ("deployments", ("get",)),
        ("replicasets", ("list",)),
        ("pods", ("list",)),
        ("events", ("list",)),
    }


def test_the_diagnostics_settings_are_valid_and_turn_no_remediation_on():
    data = yaml.safe_load((DIAGNOSTICS_DIR / "component/configmap-patch.yaml").read_text())["data"]

    assert set(data) == {"AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED", "AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES"}
    settings = Settings(
        kubernetes_diagnostics_enabled=data["AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED"] == "true",
        kubernetes_diagnostics_namespaces_raw=data["AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES"],
    )
    assert settings.kubernetes_diagnostics_scope is not None


@needs_kubectl
def test_diagnostics_and_remediation_can_be_used_together(tmp_path):
    shutil.copytree(K8S_DIR, tmp_path / "k8s")
    own = tmp_path / "k8s/own"
    own.mkdir()
    (own / "kustomization.yaml").write_text(
        yaml.safe_dump({"resources": ["../remediation"], "components": ["../diagnostics/component"]})
    )

    documents = _build(own)
    [config] = [d for d in documents if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "aegis-config"]

    assert config["data"]["AEGIS_KUBERNETES_ENABLED"] == "true"
    assert config["data"]["AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED"] == "true"
    assert [d["metadata"]["name"] for d in documents if d["kind"] == "ServiceAccount"] == ["aegis-control"]
