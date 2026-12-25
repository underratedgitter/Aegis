"""The Helm chart mirrors deploy/k8s/base, so it is held to the same contract.

The structural checks always run. The rendering checks need the helm binary (CI's Ubuntu
runners have it) and are skipped where it is missing, unless AEGIS_REQUIRE_HELM is set, as the
helm CI job does; they run `helm lint` and `helm template`.
"""

import json
import os
import re
import shutil
import subprocess
import tomllib
from collections import Counter
from pathlib import Path

import pytest
import yaml
from pod_security import pod_specs, restricted_violations

from aegis.catalog import load_catalog

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy/helm/aegis"
TEMPLATES = CHART / "templates"
K8S = ROOT / "deploy/k8s"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
CHART_YAML = yaml.safe_load((CHART / "Chart.yaml").read_text())
VALUES = yaml.safe_load((CHART / "values.yaml").read_text())
HELM = shutil.which("helm")
needs_helm = pytest.mark.skipif(HELM is None, reason="helm is not installed")
FIX_OWNERSHIP = ("--set", "persistence.fixOwnership=true")
# Everything optional, except fixOwnership: the one switch that needs root.
EVERYTHING_ON = (
    "--set", "ingress.enabled=true",
    "--set", "prometheusRule.enabled=true",
    "--set", "serviceMonitor.enabled=true",
    "--set", "networkPolicy.enabled=true",
    "--set", "networkPolicy.egress.enabled=true",
    "--set-json", 'networkPolicy.egress.rules=[{"ports":[{"protocol":"TCP","port":443}]}]',
    "--set", "kubernetesRemediation.enabled=true",
    "--set", "kubernetesRemediation.namespaces={shop}",
    "--set", "secrets.existingMetricsSecret=aegis-metrics",
    "--set-string", 'catalog.content=[[services]]\nadmin_url = "http://api"',
)  # fmt: skip


def test_ci_does_not_skip_the_rendering_checks():
    """AEGIS_REQUIRE_HELM is set by the helm CI job, so a runner that loses helm fails instead of skipping."""
    if os.environ.get("AEGIS_REQUIRE_HELM") and HELM is None:
        pytest.fail("AEGIS_REQUIRE_HELM is set but the helm binary was not found")


def _base(kind: str, name: str) -> dict:
    for path in sorted((K8S / "base").glob("*.yaml")):
        for document in yaml.safe_load_all(path.read_text()):
            if document and document["kind"] == kind and document["metadata"]["name"] == name:
                return document
    raise LookupError(f"{kind}/{name} is not in deploy/k8s/base")


def _flatten(value: object, prefix: str = "") -> dict[str, object]:
    if isinstance(value, dict):
        return {key: leaf for name, item in value.items() for key, leaf in _flatten(item, f"{prefix}{name}.").items()}
    return {prefix.rstrip("."): value}


class TestChartFiles:
    def test_the_chart_describes_this_release(self):
        assert CHART_YAML["apiVersion"] == "v2"
        assert CHART_YAML["name"] == "aegis"
        assert CHART_YAML["appVersion"] == PYPROJECT["project"]["version"]
        assert re.fullmatch(r"\d+\.\d+\.\d+", CHART_YAML["version"])

    def test_the_chart_ships_the_same_pieces_as_the_kustomize_base(self):
        assert {path.name for path in TEMPLATES.iterdir()} == {
            "NOTES.txt",
            "_helpers.tpl",
            "backup.yaml",
            "configmap.yaml",
            "deployment.yaml",
            "ingress.yaml",
            "kubernetes-diagnostics.yaml",
            "kubernetes-remediation.yaml",
            "networkpolicy.yaml",
            "prometheusrule.yaml",
            "pvc.yaml",
            "service.yaml",
            "servicemonitor.yaml",
        }

    def test_the_defaults_are_safe(self):
        assert VALUES["ingress"]["enabled"] is False
        assert VALUES["prometheusRule"]["enabled"] is False
        assert VALUES["serviceMonitor"]["enabled"] is False
        assert VALUES["networkPolicy"]["enabled"] is False
        assert VALUES["networkPolicy"]["egress"] == {"enabled": False, "rules": []}
        assert VALUES["catalog"]["hasAdminUrl"] is None
        assert VALUES["persistence"]["fixOwnership"] is False
        assert VALUES["secrets"]["existingMetricsSecret"] == ""
        assert VALUES["prometheusRule"]["job"] == ""
        assert VALUES["kubernetesRemediation"] == {"enabled": False, "namespaces": [], "minReplicas": 1, "maxReplicas": 3}
        assert VALUES["backup"]["enabled"] is True
        assert VALUES["image"]["tag"] == ""
        assert VALUES["service"]["type"] == "ClusterIP"

    def test_values_hold_secret_names_never_secret_values(self):
        names = [name.lower() for name in _flatten(VALUES)]

        assert not [name for name in names if re.search(r"apikey|password|token|servicekey|clientsecret", name)]
        assert VALUES["secrets"]["existingSecret"] == "aegis-secrets"
        assert VALUES["secrets"]["existingServiceSecret"] == "aegis-service-secrets"

    def test_the_replica_count_is_not_a_value(self):
        # The engine and the SQLite writer share one process, so the Deployment is fixed at one.
        deployment = (TEMPLATES / "deployment.yaml").read_text()

        assert "replicas" not in VALUES
        assert re.search(r"^  replicas: 1$", deployment, re.MULTILINE)
        assert re.search(r"^    type: Recreate$", deployment, re.MULTILINE)
        assert ".Values.replicas" not in deployment
        assert "replicas" in (CHART / "values.yaml").read_text()  # the reason is written down

    def test_the_control_plane_loads_the_admin_and_the_service_secrets(self):
        deployment = (TEMPLATES / "deployment.yaml").read_text()

        assert ".Values.secrets.existingSecret" in deployment
        assert ".Values.secrets.existingServiceSecret" in deployment
        assert "AEGIS_SERVICE_KEY" in deployment

    def test_the_pod_gets_a_token_only_through_a_kubernetes_switch(self):
        deployment = (TEMPLATES / "deployment.yaml").read_text()
        remediation = (TEMPLATES / "kubernetes-remediation.yaml").read_text()

        assert re.search(
            r"\{\{- if or \.Values\.kubernetesRemediation\.enabled \.Values\.kubernetesDiagnostics\.enabled \}\}\n[^{]*serviceAccountName[^\n]*\n\s+automountServiceAccountToken: true\n"
            r"\s+\{\{- else \}\}\n[^\n]*\n\s+automountServiceAccountToken: false",
            deployment,
        )
        assert remediation.startswith("{{- if .Values.kubernetesRemediation.enabled }}")

    def test_the_remediation_role_matches_the_kustomize_overlay(self):
        chart = (TEMPLATES / "kubernetes-remediation.yaml").read_text()
        overlay = yaml.safe_load_all((K8S / "remediation/target-namespace/role.yaml").read_text())
        [role] = [d for d in overlay if d["kind"] == "Role"]
        rules = [
            {"apiGroups": ["apps"], "resources": re.findall(r"[\w/]+", resources), "verbs": re.findall(r"\w+", verbs)}
            for resources, verbs in re.findall(r"resources: \[([^\]]+)\]\n\s+verbs: \[([^\]]+)\]", chart)
        ]

        assert rules == role["rules"]

    def test_the_diagnostics_role_only_reads_and_matches_the_kustomize_overlay(self):
        chart = (TEMPLATES / "kubernetes-diagnostics.yaml").read_text()
        overlay = yaml.safe_load_all((K8S / "diagnostics/target-namespace/role.yaml").read_text())
        [role] = [d for d in overlay if d["kind"] == "Role"]
        rules = [
            {
                "apiGroups": yaml.safe_load(f"[{group}]"),
                "resources": re.findall(r"[\w/]+", resources),
                "verbs": re.findall(r"\w+", verbs),
            }
            for group, resources, verbs in re.findall(
                r"apiGroups: \[([^\]]+)\]\n\s+resources: \[([^\]]+)\]\n\s+verbs: \[([^\]]+)\]", chart
            )
        ]

        assert chart.startswith("{{- if .Values.kubernetesDiagnostics.enabled }}")
        assert VALUES["kubernetesDiagnostics"] == {"enabled": False, "namespaces": []}
        assert rules == role["rules"]

    def test_the_image_defaults_to_the_app_version(self):
        assert ".Chart.AppVersion" in (TEMPLATES / "_helpers.tpl").read_text()

    def test_the_alerts_are_the_ones_the_kustomize_monitoring_ships(self):
        shipped = (K8S / "monitoring/base/prometheusrule.yaml").read_text()
        chart = (TEMPLATES / "prometheusrule.yaml").read_text()

        assert re.findall(r"- alert: (\w+)", chart) == re.findall(r"- alert: (\w+)", shipped)


def _refused(*arguments: str) -> str:
    """The error of a `helm template` that must fail."""
    result = subprocess.run(
        [str(HELM), "template", "aegis", str(CHART), *arguments], capture_output=True, text=True, check=False
    )
    assert result.returncode != 0
    return result.stderr


def _names(error: str, value: str) -> bool:
    """Whether Helm's schema error names a value; Helm 3 and 4 write its path differently."""
    return value in error or f"/{value.replace('.', '/')}" in error


def _template(*arguments: str, release: str = "aegis", chart: Path = CHART) -> list[dict]:
    result = subprocess.run(
        [str(HELM), "template", release, str(chart), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return [document for document in yaml.safe_load_all(result.stdout) if document]


def _one(documents: list[dict], kind: str, name: str | None = None) -> dict:
    [found] = [d for d in documents if d["kind"] == kind and (name is None or d["metadata"]["name"] == name)]
    return found


def _pod(deployment: dict) -> dict:
    return deployment["spec"]["template"]["spec"]


def _job_pod(cronjob: dict) -> dict:
    return cronjob["spec"]["jobTemplate"]["spec"]["template"]["spec"]


@needs_helm
class TestRendering:
    def test_helm_lint_is_clean(self):
        result = subprocess.run(
            [str(HELM), "lint", "--strict", str(CHART)], capture_output=True, text=True, check=False
        )

        assert result.returncode == 0, result.stdout + result.stderr

    def test_the_default_render_is_the_kustomize_base_without_the_demo_services(self):
        documents = _template()

        assert Counter(d["kind"] for d in documents) == {
            "ConfigMap": 1,
            "PersistentVolumeClaim": 2,
            "Service": 1,
            "Deployment": 1,
            "CronJob": 1,
        }

    def test_nothing_secret_is_rendered(self):
        assert "Secret" not in {d["kind"] for d in _template("--set", "ingress.enabled=true")}

    def test_there_is_one_replica_and_no_way_to_ask_for_more(self):
        deployment = _one(_template("--set", "replicas=3", "--set", "replicaCount=3"), "Deployment")

        assert deployment["spec"]["replicas"] == 1
        assert deployment["spec"]["strategy"] == {"type": "Recreate"}

    def test_the_control_pod_matches_the_kustomize_base(self):
        rendered = _pod(_one(_template(), "Deployment"))
        base = _pod(_base("Deployment", "control"))

        for field in ("securityContext", "terminationGracePeriodSeconds", "automountServiceAccountToken"):
            assert rendered[field] == base[field]
        assert "initContainers" not in rendered
        assert "initContainers" not in base
        [container], [expected] = rendered["containers"], base["containers"]
        for field in ("securityContext", "readinessProbe", "livenessProbe", "resources", "ports", "env", "terminationMessagePolicy"):
            assert container[field] == expected[field], field
        assert container["volumeMounts"] == expected["volumeMounts"]
        assert [v["name"] for v in rendered["volumes"]] == [v["name"] for v in base["volumes"]]

    def test_the_admin_and_service_secrets_are_referenced_not_inlined(self):
        container = _pod(_one(_template("--set", "secrets.extra={aegis-oidc}"), "Deployment"))["containers"][0]

        assert [ref["secretRef"]["name"] for ref in container["envFrom"] if "secretRef" in ref] == [
            "aegis-secrets",
            "aegis-service-secrets",
            "aegis-oidc",
        ]
        assert container["envFrom"][0]["configMapRef"]["name"] == "aegis-config"

    def test_every_reference_resolves_within_the_release(self):
        documents = _template(release="prod")
        claims = {d["metadata"]["name"] for d in documents if d["kind"] == "PersistentVolumeClaim"}
        configmaps = {d["metadata"]["name"] for d in documents if d["kind"] == "ConfigMap"}
        deployment = _one(documents, "Deployment")
        job_pod = _job_pod(_one(documents, "CronJob"))
        pods = [_pod(deployment), job_pod]

        for pod in pods:
            for volume in pod["volumes"]:
                if "persistentVolumeClaim" in volume:
                    assert volume["persistentVolumeClaim"]["claimName"] in claims
            for container in pod["containers"]:
                for ref in container.get("envFrom", []):
                    if "configMapRef" in ref:
                        assert ref["configMapRef"]["name"] in configmaps
        assert deployment["metadata"]["name"] == "prod-aegis"

    def test_the_service_and_the_backup_find_the_control_pod(self):
        documents = _template()
        labels = _one(documents, "Deployment")["spec"]["template"]["metadata"]["labels"]
        job_pod = _job_pod(_one(documents, "CronJob"))
        affinity = job_pod["affinity"]["podAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"][0]

        assert _one(documents, "Service")["spec"]["selector"].items() <= labels.items()
        assert _one(documents, "Deployment")["spec"]["selector"]["matchLabels"].items() <= labels.items()
        assert affinity["labelSelector"]["matchLabels"].items() <= labels.items()

    def test_the_backup_matches_the_kustomize_base(self):
        rendered = _one(_template(), "CronJob")
        base = _base("CronJob", "backup")

        for field in ("schedule", "timeZone", "concurrencyPolicy", "startingDeadlineSeconds"):
            assert rendered["spec"][field] == base["spec"][field]
        pod = _job_pod(rendered)
        expected = _job_pod(base)
        assert pod["securityContext"] == expected["securityContext"]
        assert pod["automountServiceAccountToken"] is expected["automountServiceAccountToken"] is False
        assert pod["containers"][0]["command"] == expected["containers"][0]["command"]
        assert pod["containers"][0]["securityContext"] == expected["containers"][0]["securityContext"]
        assert pod["containers"][0]["env"] == expected["containers"][0]["env"]
        assert "initContainers" not in pod
        assert "initContainers" not in expected

    def test_the_ownership_containers_match_the_kustomize_component(self):
        documents = _template(*FIX_OWNERSHIP)
        component = K8S / "fix-ownership"
        control = yaml.safe_load((component / "control-plane-patch.yaml").read_text())
        backup = yaml.safe_load((component / "backup-patch.yaml").read_text())

        for rendered, patch in (
            (_pod(_one(documents, "Deployment")), _pod(control)),
            (_job_pod(_one(documents, "CronJob")), _job_pod(backup)),
        ):
            [init], [expected] = rendered["initContainers"], patch["initContainers"]
            for field in ("name", "command", "securityContext", "volumeMounts"):
                assert init[field] == expected[field], field
            assert init["image"] == rendered["containers"][0]["image"]

    def test_the_backup_can_be_turned_off_and_tuned(self):
        off = _template("--set", "backup.enabled=false")
        tuned = _one(_template("--set", "backup.schedule=5 4 * * *", "--set", "backup.retentionDays=3"), "CronJob")

        assert {d["kind"] for d in off} == {"ConfigMap", "PersistentVolumeClaim", "Service", "Deployment"}
        assert tuned["spec"]["schedule"] == "5 4 * * *"
        env = _job_pod(tuned)["containers"][0]["env"]
        assert env == [{"name": "BACKUP_RETENTION_DAYS", "value": "3"}]

    def test_ingress_is_off_by_default_and_allows_its_host_when_on(self):
        assert "Ingress" not in {d["kind"] for d in _template()}

        documents = _template(
            "--set", "ingress.enabled=true",
            "--set", "ingress.className=nginx",
            "--set-json", 'ingress.hosts=[{"host":"aegis.corp.example"}]',
            "--set-json", 'ingress.tls=[{"secretName":"aegis-tls","hosts":["aegis.corp.example"]}]',
            "--set", "allowedHosts={aegis.internal}",
        )  # fmt: skip
        ingress = _one(documents, "Ingress")

        assert ingress["spec"]["ingressClassName"] == "nginx"
        assert ingress["spec"]["rules"][0]["host"] == "aegis.corp.example"
        backend = ingress["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]
        assert backend["name"] == _one(documents, "Service")["metadata"]["name"]
        assert _one(documents, "ConfigMap")["data"]["AEGIS_ALLOWED_HOSTS"] == "aegis.internal,aegis.corp.example"

    def test_settings_pass_through_as_strings_but_the_paths_are_fixed(self):
        data = _one(
            _template(
                "--set-json", 'config.AEGIS_REMEDIATION_DRY_RUN=true',
                "--set", "config.AEGIS_RETENTION_DAYS=7",
                "--set", "config.AEGIS_DB_PATH=/elsewhere.db",
                "--set", "prometheusUrl=http://prom:9090",
            ),
            "ConfigMap",
        )["data"]  # fmt: skip

        assert data["AEGIS_REMEDIATION_DRY_RUN"] == "true"
        assert data["AEGIS_RETENTION_DAYS"] == "7"
        assert data["AEGIS_DB_PATH"] == "/data/aegis.db"
        assert data["PROMETHEUS_URL"] == "http://prom:9090"
        assert "AEGIS_ALLOWED_HOSTS" not in data

    def test_a_catalog_is_mounted_and_pointed_at(self):
        catalog = '[[services]]\nname = "api"\n'
        documents = _template("--set-string", f"catalog.content={catalog}")
        pod = _pod(_one(documents, "Deployment"))

        assert _one(documents, "ConfigMap", "aegis-catalog")["data"]["catalog.toml"].strip() == catalog.strip()
        assert _one(documents, "ConfigMap", "aegis-config")["data"]["AEGIS_CATALOG_PATH"] == "/etc/aegis/catalog/catalog.toml"
        assert {"name": "catalog", "mountPath": "/etc/aegis/catalog", "readOnly": True} in pod["containers"][0]["volumeMounts"]
        assert {"name": "catalog", "configMap": {"name": "aegis-catalog"}} in pod["volumes"]

    def test_an_ai_gateway_and_its_certificate_are_passed_to_the_control_plane(self):
        documents = _template(
            "--set", "openai.baseUrl=https://ai-gateway.example.com/v1", "--set", "openai.caConfigMap=corp-ca"
        )
        pod = _pod(_one(documents, "Deployment"))
        config = _one(documents, "ConfigMap", "aegis-config")["data"]

        assert config["OPENAI_BASE_URL"] == "https://ai-gateway.example.com/v1"
        assert config["AEGIS_OPENAI_CA_FILE"] == "/etc/aegis/openai-ca/ca.crt"
        assert {"name": "openai-ca", "mountPath": "/etc/aegis/openai-ca", "readOnly": True} in pod["containers"][0]["volumeMounts"]
        assert {"name": "openai-ca", "configMap": {"name": "corp-ca"}} in pod["volumes"]

    def test_no_ai_gateway_is_configured_by_default(self):
        documents = _template()

        assert not {"OPENAI_BASE_URL", "AEGIS_OPENAI_CA_FILE"} & set(_one(documents, "ConfigMap", "aegis-config")["data"])
        assert "openai-ca" not in {volume["name"] for volume in _pod(_one(documents, "Deployment"))["volumes"]}

    def test_a_config_change_restarts_the_pod(self):
        def checksum(*arguments: str) -> str:
            deployment = _one(_template(*arguments), "Deployment")
            return deployment["spec"]["template"]["metadata"]["annotations"]["checksum/config"]

        assert checksum() == checksum()
        assert checksum() != checksum("--set", "config.AEGIS_RETENTION_DAYS=7")

    def test_the_image_follows_the_app_version_unless_pinned(self):
        def image(*arguments: str) -> str:
            return _pod(_one(_template(*arguments), "Deployment"))["containers"][0]["image"]

        assert image() == f"ghcr.io/underratedgitter/aegis:{PYPROJECT['project']['version']}"
        assert image("--set", "image.tag=9.9.9").endswith(":9.9.9")

    def test_prometheus_rules_are_optional_and_match_the_shipped_alerts(self):
        assert "PrometheusRule" not in {d["kind"] for d in _template()}

        documents = _template("--set", "prometheusRule.enabled=true", "--set", "prometheusRule.job=aegis")
        rule = _one(documents, "PrometheusRule")
        default_job = _one(_template("--set", "prometheusRule.enabled=true", release="prod"), "PrometheusRule")
        shipped = yaml.safe_load((K8S / "monitoring/base/prometheusrule.yaml").read_text())

        groups = {group["name"]: group["rules"] for group in rule["spec"]["groups"]}
        assert {name: [r["alert"] for r in rules] for name, rules in groups.items()} == {
            group["name"]: [r["alert"] for r in group["rules"]] for group in shipped["spec"]["groups"]
        }
        assert rule["metadata"]["labels"]["release"] == "kube-prometheus-stack"
        expressions = {r["alert"]: r["expr"] for rules in groups.values() for r in rules}
        assert 'up{job="aegis"}' in expressions["AegisControlPlaneDown"]
        # Unset, the job is the Service name, which is what a ServiceMonitor labels the scrape with.
        default_expr = default_job["spec"]["groups"][0]["rules"][0]["expr"]
        assert default_expr == 'up{job="prod-aegis"} == 0'
        assert 'persistentvolumeclaim="aegis-data"' in expressions["AegisDataVolumeFilling"]
        assert 'cronjob="aegis-backup"' in expressions["AegisBackupStale"]
        descriptions = json.dumps([r["annotations"]["description"] for rules in groups.values() for r in rules])
        assert "{{ $value | humanizeDuration }}" in descriptions
        assert "{{ $labels.destination }}" in descriptions

    def test_the_pods_get_no_service_account_token(self):
        documents = _template()

        assert _pod(_one(documents, "Deployment"))["automountServiceAccountToken"] is False
        assert _job_pod(_one(documents, "CronJob"))["automountServiceAccountToken"] is False

    def test_remediation_is_off_by_default_and_adds_no_rbac(self):
        documents = _template()
        data = _one(documents, "ConfigMap")["data"]

        assert not {"ServiceAccount", "Role", "RoleBinding"} & {d["kind"] for d in documents}
        # Named even when off: Kubernetes keeps the previous account on a Deployment whose manifest
        # merely stops naming one, and Helm deletes it, so the next pod could not be created.
        assert _pod(_one(documents, "Deployment"))["serviceAccountName"] == "default"
        assert not [name for name in data if name.startswith("AEGIS_KUBERNETES")]

    def test_enabling_remediation_scopes_rbac_to_each_namespace(self):
        documents = _template(
            "--namespace", "aegis", "--set", "kubernetesRemediation.enabled=true",
            "--set", "kubernetesRemediation.namespaces={shop,billing}",
            "--set", "kubernetesRemediation.maxReplicas=5",
        )  # fmt: skip
        pod = _pod(_one(documents, "Deployment"))
        data = _one(documents, "ConfigMap")["data"]
        account = _one(documents, "ServiceAccount")
        roles = [d for d in documents if d["kind"] == "Role"]
        bindings = [d for d in documents if d["kind"] == "RoleBinding"]

        assert (pod["serviceAccountName"], pod["automountServiceAccountToken"]) == (account["metadata"]["name"], True)
        assert not [d for d in documents if d["kind"] == "ClusterRole" or d["kind"] == "ClusterRoleBinding"]
        assert sorted(d["metadata"]["namespace"] for d in roles) == ["billing", "shop"]
        assert sorted(d["metadata"]["namespace"] for d in bindings) == ["billing", "shop"]
        for binding in bindings:
            assert binding["subjects"] == [{"kind": "ServiceAccount", "name": account["metadata"]["name"], "namespace": "aegis"}]
        assert data["AEGIS_KUBERNETES_ENABLED"] == "true"
        assert data["AEGIS_KUBERNETES_NAMESPACES"] == "shop,billing"
        assert (data["AEGIS_KUBERNETES_MIN_REPLICAS"], data["AEGIS_KUBERNETES_MAX_REPLICAS"]) == ("1", "5")
        # The backup job never needs the cluster.
        assert _job_pod(_one(documents, "CronJob"))["automountServiceAccountToken"] is False

    def test_enabling_remediation_without_namespaces_is_refused(self):
        result = subprocess.run(
            [str(HELM), "template", "aegis", str(CHART), "--set", "kubernetesRemediation.enabled=true"],
            capture_output=True,
            text=True,
            check=False,
        )

        assert result.returncode != 0
        assert "kubernetesRemediation.namespaces must list" in result.stderr

    @pytest.mark.parametrize("remediation", ["false", "true"])
    def test_diagnostics_add_read_only_roles_and_one_service_account(self, remediation):
        documents = _template(
            "--set", "kubernetesDiagnostics.enabled=true", "--set", "kubernetesDiagnostics.namespaces={shop}",
            "--set", f"kubernetesRemediation.enabled={remediation}", "--set", "kubernetesRemediation.namespaces={ops}",
        )  # fmt: skip
        data = _one(documents, "ConfigMap")["data"]
        account = _one(documents, "ServiceAccount")
        [role] = [d for d in documents if d["kind"] == "Role" and d["metadata"]["name"].endswith("-diagnostics")]

        assert _pod(_one(documents, "Deployment"))["serviceAccountName"] == account["metadata"]["name"]
        assert role["metadata"]["namespace"] == "shop"
        assert {verb for rule in role["rules"] for verb in rule["verbs"]} == {"get", "list"}
        assert data["AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES"] == "shop"
        assert ("AEGIS_KUBERNETES_ENABLED" in data) is (remediation == "true")

    def test_enabling_diagnostics_without_namespaces_is_refused(self):
        error = _refused("--set", "kubernetesDiagnostics.enabled=true")

        assert "kubernetesDiagnostics.namespaces must list" in error

    def test_the_service_monitor_is_off_by_default_and_selects_the_control_service(self):
        assert "ServiceMonitor" not in {d["kind"] for d in _template()}

        documents = _template("--set", "serviceMonitor.enabled=true", release="prod")
        monitor = _one(documents, "ServiceMonitor")
        service = _one(documents, "Service")

        assert monitor["metadata"]["labels"]["release"] == "kube-prometheus-stack"
        assert monitor["spec"]["selector"]["matchLabels"].items() <= service["metadata"]["labels"].items()
        [endpoint] = monitor["spec"]["endpoints"]
        assert endpoint["port"] == service["spec"]["ports"][0]["name"]
        assert endpoint["path"] == "/metrics"
        assert "authorization" not in endpoint
        env = _pod(_one(documents, "Deployment"))["containers"][0]["env"]
        assert [e["name"] for e in env] == ["PORT"]

    def test_a_metrics_token_secret_is_referenced_by_the_pod_and_the_scraper(self):
        documents = _template(
            "--set", "serviceMonitor.enabled=true",
            "--set", "secrets.existingMetricsSecret=aegis-metrics",
            "--set", "secrets.metricsSecretKey=token",
        )  # fmt: skip
        [endpoint] = _one(documents, "ServiceMonitor")["spec"]["endpoints"]
        env = _pod(_one(documents, "Deployment"))["containers"][0]["env"]

        reference = {"name": "aegis-metrics", "key": "token"}
        assert endpoint["authorization"] == {"credentials": reference}
        assert {"name": "AEGIS_METRICS_TOKEN", "valueFrom": {"secretKeyRef": reference}} in env
        assert "Secret" not in {d["kind"] for d in documents}

    def test_the_network_policy_is_off_by_default_and_guards_the_control_pod_port(self):
        assert "NetworkPolicy" not in {d["kind"] for d in _template()}

        documents = _template("--set", "networkPolicy.enabled=true")
        policy = _one(documents, "NetworkPolicy")["spec"]
        labels = _one(documents, "Deployment")["spec"]["template"]["metadata"]["labels"]
        container_port = _pod(_one(documents, "Deployment"))["containers"][0]["ports"][0]["containerPort"]

        assert policy["podSelector"]["matchLabels"].items() <= labels.items()
        assert policy["policyTypes"] == ["Ingress"]
        [rule] = policy["ingress"]
        assert rule["ports"] == [{"protocol": "TCP", "port": container_port}]
        assert {peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] for peer in rule["from"]} == {
            "monitoring",
            "ingress-nginx",
        }

    def test_an_empty_peer_list_allows_any_source_on_the_port(self):
        documents = _template("--set", "networkPolicy.enabled=true", "--set-json", "networkPolicy.ingressFrom=[]")

        [rule] = _one(documents, "NetworkPolicy")["spec"]["ingress"]
        assert "from" not in rule

    def test_outgoing_rules_are_off_by_default_and_never_cut_off_dns(self):
        policy = _one(_template("--set", "networkPolicy.enabled=true"), "NetworkPolicy")["spec"]
        assert "egress" not in policy

        rule = {"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}], "ports": [{"protocol": "TCP", "port": 9090}]}
        limited = _one(
            _template(
                "--set", "networkPolicy.enabled=true",
                "--set", "networkPolicy.egress.enabled=true",
                "--set-json", f"networkPolicy.egress.rules={json.dumps([rule])}",
            ),
            "NetworkPolicy",
        )["spec"]

        assert limited["policyTypes"] == ["Ingress", "Egress"]
        assert limited["egress"] == [
            {"ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}]},
            rule,
        ]
        assert limited["ingress"] == policy["ingress"]

    def test_outgoing_rules_that_are_switched_off_change_nothing(self):
        on = ("--set", "networkPolicy.enabled=true")
        rules = ("--set-json", 'networkPolicy.egress.rules=[{"ports":[{"protocol":"TCP","port":443}]}]')

        assert _template(*on, "--set", "networkPolicy.egress.enabled=false") == _template(*on)
        assert _template(*on, "--set", "networkPolicy.egress.enabled=false", *rules) == _template(*on)

    def test_limiting_everything_by_an_empty_list_is_refused(self):
        error = _refused("--set", "networkPolicy.enabled=true", "--set", "networkPolicy.egress.enabled=true")

        assert "networkPolicy.egress.rules is empty" in error


@needs_helm
class TestWrongTypes:
    """A wrong type is refused by name; the text "false" is a true value to a template."""

    @pytest.mark.parametrize(
        "switch",
        [
            "persistence.fixOwnership",
            "backup.enabled",
            "ingress.enabled",
            "prometheusRule.enabled",
            "serviceMonitor.enabled",
            "networkPolicy.enabled",
            "networkPolicy.egress.enabled",
            "kubernetesRemediation.enabled",
            "kubernetesDiagnostics.enabled",
            "catalog.hasAdminUrl",
        ],
    )
    def test_text_is_not_a_switch(self, switch):
        assert _names(_refused("--set-string", f"{switch}=false"), switch)

    @pytest.mark.parametrize("value", ["[]", '[{"ports":[{"port":443}]}]', "false"])
    def test_an_egress_list_that_older_charts_ignored_does_not_isolate_the_pod(self, value):
        error = _refused("--set", "networkPolicy.enabled=true", "--set-json", f"networkPolicy.egress={value}")

        assert _names(error, "networkPolicy.egress")

    @pytest.mark.parametrize("name", ["networkPolicy.ingressFrom", "networkPolicy.egress.rules"])
    def test_rules_are_a_list_of_mappings(self, name):
        for value in ('{"to": []}', '["monitoring"]'):
            assert _names(_refused("--set-json", f"{name}={value}"), name)

    def test_text_never_starts_a_root_container_even_without_the_schema(self, tmp_path):
        chart = tmp_path / "aegis"
        shutil.copytree(CHART, chart, ignore=shutil.ignore_patterns("values.schema.json"))
        documents = _template("--set-string", "persistence.fixOwnership=false", chart=chart)

        assert restricted_violations(documents) == []


@needs_helm
class TestRestrictedClusters:
    """Every pod must be accepted by a namespace that enforces the "restricted" Pod Security Standard."""

    @pytest.mark.parametrize("arguments", [(), EVERYTHING_ON], ids=["defaults", "everything on"])
    def test_every_pod_is_restricted(self, arguments):
        # `helm template` renders hooks and the pods `helm test` runs as well.
        documents = _template(*arguments)

        assert len([pod for document in documents for pod in pod_specs(document)]) >= 2
        assert restricted_violations(documents) == []

    def test_the_data_stays_writable_through_the_volume_group(self):
        documents = _template()

        for pod in (_pod(_one(documents, "Deployment")), _job_pod(_one(documents, "CronJob"))):
            assert pod["securityContext"]["fsGroup"] == pod["securityContext"]["runAsGroup"] == 10001

    def test_only_the_ownership_containers_break_the_rules_and_only_when_asked_for(self):
        violations = restricted_violations(_template(*FIX_OWNERSHIP))

        assert {violation.split(": ")[1] for violation in violations} == {"fix-data-ownership", "fix-backup-ownership"}

    def test_values_from_an_older_release_still_render(self):
        # `helm upgrade --reuse-values` keeps the old values, which lack the new keys.
        documents = _template(
            "--set", "persistence.fixOwnership=null",
            "--set", "networkPolicy.enabled=true",
            "--set", "networkPolicy.egress=null",
        )  # fmt: skip

        assert restricted_violations(documents) == []
        assert _one(documents, "NetworkPolicy")["spec"]["policyTypes"] == ["Ingress"]


PAYMENTS = (ROOT / "examples/payments-catalog.toml").read_text()
# Neither can be told from the text alone: a label that looks like the key, and the key in disguise.
LOOKS_LIKE_ONE = PAYMENTS.replace("{job=\"payments\"}'\n\n[[services]]", "{job=\"payments\",admin_url=\"x\"}'\n\n[[services]]")
DISGUISED = PAYMENTS.replace('name = "payments"\n', 'name = "payments"\n"admin\\u005furl" = "http://payments"\n', 1)
PLAIN = PAYMENTS.replace('name = "payments"\n', 'name = "payments"\nadmin_url = "http://payments"\n', 1)


def _content(catalog: str) -> tuple[str, str]:
    return ("--set-json", f"catalog.content={json.dumps(catalog)}")


def _service_secret(*arguments: str) -> dict:
    sources = _pod(_one(_template(*arguments), "Deployment"))["containers"][0]["envFrom"]
    [reference] = [s["secretRef"] for s in sources if s.get("secretRef", {}).get("name") == "aegis-service-secrets"]
    return reference


def _notes(tmp_path: Path, *arguments: str) -> str:
    """NOTES.txt as `helm install` prints it; `helm template` leaves it out, so render it as a manifest."""
    chart = tmp_path / "aegis"
    shutil.copytree(CHART, chart)
    (chart / "templates/NOTES.txt").rename(chart / "templates/_notes.tpl")
    notes = (chart / "templates/_notes.tpl").read_text()
    (chart / "templates/_notes.tpl").write_text('{{- define "notes" -}}\n' + notes + "{{- end -}}\n")
    (chart / "templates/notes.yaml").write_text('notes: {{ include "notes" . | toJson }}\n')
    result = subprocess.run(
        [str(HELM), "template", "aegis", str(chart), "-n", "ops", "-s", "templates/notes.yaml", *arguments],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return yaml.safe_load(result.stdout)["notes"]


def test_the_example_catalogs_say_what_the_tests_below_assume(tmp_path):
    def targets(catalog: str) -> set[str]:
        path = tmp_path / "catalog.toml"
        path.write_text(catalog)
        return set(load_catalog(str(path)).remediation_targets)

    assert LOOKS_LIKE_ONE != PAYMENTS
    assert targets(PAYMENTS) == targets(LOOKS_LIKE_ONE) == set()
    assert targets(DISGUISED) == targets(PLAIN) == {"payments"}


@needs_helm
class TestServiceSecret:
    def test_the_bundled_catalog_does_not_need_the_secret(self):
        assert _service_secret()["optional"] is True

    @pytest.mark.parametrize(
        "catalog", [PAYMENTS, LOOKS_LIKE_ONE, DISGUISED, PLAIN], ids=["none", "looks like one", "disguised", "plain"]
    )
    def test_a_catalog_of_your_own_waits_for_the_secret_unless_you_say_otherwise(self, catalog):
        # The chart does not guess from the text: waiting is visible, a fix that fails later is not.
        assert _service_secret(*_content(catalog))["optional"] is False
        assert _service_secret(*_content(catalog), "--set", "catalog.hasAdminUrl=false")["optional"] is True
        assert _service_secret(*_content(catalog), "--set", "catalog.hasAdminUrl=true")["optional"] is False

    def test_a_catalog_mounted_elsewhere_counts_as_your_own(self):
        mounted = ("--set", "config.AEGIS_CATALOG_PATH=/config/catalog.toml")

        assert _service_secret(*mounted)["optional"] is False
        assert _service_secret(*mounted, "--set", "catalog.hasAdminUrl=false")["optional"] is True

    def test_a_catalog_the_chart_cannot_see_is_declared(self):
        # AEGIS_CATALOG_PATH from a Secret, for example.
        assert _service_secret("--set", "catalog.hasAdminUrl=true")["optional"] is False

    def test_the_admin_secret_is_always_required(self):
        sources = _pod(_one(_template(), "Deployment"))["containers"][0]["envFrom"]
        [reference] = [s["secretRef"] for s in sources if s.get("secretRef", {}).get("name") == "aegis-secrets"]

        assert "optional" not in reference

    def test_the_install_notes_say_how_to_create_the_secret_only_when_it_is_needed(self, tmp_path):
        catalog = ("--set-json", 'catalog.content="[[services]]\\nadmin_url = \\"http://api\\""')

        assert "AEGIS_SERVICE_KEY" not in _notes(tmp_path / "default")
        assert "AEGIS_SERVICE_KEY" not in _notes(tmp_path / "without", *catalog, "--set", "catalog.hasAdminUrl=false")
        needed = _notes(tmp_path / "needed", *catalog)
        assert "catalog.hasAdminUrl=false" in needed
        assert "kubectl -n ops create secret generic aegis-service-secrets" in needed
        assert "--from-literal=AEGIS_SERVICE_KEY=" in needed
        unnamed = _notes(tmp_path / "unnamed", *catalog, "--set", "secrets.existingServiceSecret=")
        assert "secrets.existingServiceSecret is empty" in unnamed
