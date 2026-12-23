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

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "deploy/helm/aegis"
TEMPLATES = CHART / "templates"
K8S = ROOT / "deploy/k8s"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())
CHART_YAML = yaml.safe_load((CHART / "Chart.yaml").read_text())
VALUES = yaml.safe_load((CHART / "values.yaml").read_text())
HELM = shutil.which("helm")
needs_helm = pytest.mark.skipif(HELM is None, reason="helm is not installed")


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
            "_helpers.tpl",
            "backup.yaml",
            "configmap.yaml",
            "deployment.yaml",
            "ingress.yaml",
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

    def test_the_pod_gets_a_token_only_through_the_remediation_switch(self):
        deployment = (TEMPLATES / "deployment.yaml").read_text()
        remediation = (TEMPLATES / "kubernetes-remediation.yaml").read_text()

        assert re.search(
            r"\{\{- if \.Values\.kubernetesRemediation\.enabled \}\}\n[^{]*serviceAccountName[^\n]*\n\s+automountServiceAccountToken: true\n"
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

    def test_the_image_defaults_to_the_app_version(self):
        assert ".Chart.AppVersion" in (TEMPLATES / "_helpers.tpl").read_text()

    def test_the_alerts_are_the_ones_the_kustomize_monitoring_ships(self):
        shipped = (K8S / "monitoring/base/prometheusrule.yaml").read_text()
        chart = (TEMPLATES / "prometheusrule.yaml").read_text()

        assert re.findall(r"- alert: (\w+)", chart) == re.findall(r"- alert: (\w+)", shipped)


def _template(*arguments: str, release: str = "aegis") -> list[dict]:
    result = subprocess.run(
        [str(HELM), "template", release, str(CHART), *arguments],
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
        assert rendered["initContainers"][0]["command"] == base["initContainers"][0]["command"]
        assert rendered["initContainers"][0]["securityContext"] == base["initContainers"][0]["securityContext"]
        [container], [expected] = rendered["containers"], base["containers"]
        for field in ("securityContext", "readinessProbe", "livenessProbe", "resources", "ports", "env"):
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
        assert "serviceAccountName" not in _pod(_one(documents, "Deployment"))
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
