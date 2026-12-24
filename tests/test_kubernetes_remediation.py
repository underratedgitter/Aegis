"""Kubernetes remediation: restart, scale and roll back a Deployment, behind every existing guard.

The cluster is a fake behind httpx.MockTransport: nothing here reaches a network or needs kubectl.
"""

import json
import re

import httpx
import pytest
from approvals import approval_of, revision_of, run

from aegis.agent import AgentInvestigator
from aegis.catalog import CatalogError, load_catalog
from aegis.kubernetes import (
    JSON_PATCH,
    MERGE_PATCH,
    RESTART_ANNOTATION,
    ROLLBACK_ANNOTATION,
    STRATEGIC_MERGE_PATCH,
    KubernetesClient,
)
from aegis.remediation import (
    RemediationActionError,
    RemediationError,
    RemediationExecutor,
    reviewable_recommendation,
)
from aegis.settings import Settings, SettingsError
from aegis.storage import Store

CATALOG = """
[[services]]
name = "payments"
liveness = "payments_down"
[services.kubernetes]
namespace = "shop"
deployment = "payments-api"

[[services]]
name = "ledger"
liveness = "ledger_down"
[services.kubernetes]
namespace = "billing"
deployment = "ledger-api"

[[signals]]
name = "payments_down"
title = "Payments is not answering metric scrapes"
severity = "high"
service = "payments"
cause = "service:payments"
query = "payments_up_gap"
threshold = 0.5

[[signals]]
name = "payments_error_rate"
title = "Payments error rate is elevated"
severity = "high"
service = "payments"
cause = "service:payments"
query = "payments_error_rate"
threshold = 0.05

[[signals]]
name = "ledger_down"
title = "Ledger is not answering metric scrapes"
severity = "high"
service = "ledger"
cause = "service:ledger"
query = "ledger_up_gap"
threshold = 0.5

[[causes]]
key = "service:payments"
hypothesis = "A bad deploy broke payments."
action = "rollback_deployment"
target = "payments"

[[causes]]
key = "service:ledger"
hypothesis = "Ledger is stuck."
"""
ALL_PAYMENTS = (
    "payments:restart_deployment,payments:scale_deployment,payments:rollback_deployment"
)
RESTART = {"action": "restart_deployment", "target": "payments", "parameters": {}}
SCALE = {"action": "scale_deployment", "target": "payments", "parameters": {"replicas": 3}}
ROLLBACK = {"action": "rollback_deployment", "target": "payments", "parameters": {}}
DEPLOYMENT_PATH = "/apis/apps/v1/namespaces/shop/deployments/payments-api"
REVISION = "deployment.kubernetes.io/revision"


class FakeCluster:
    """Just enough of the API server: one Deployment with three revisions, and a request log."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.fail_with: list[httpx.Response | Exception] = []
        self.deployment = {
            "metadata": {"uid": "dep-uid", "annotations": {REVISION: "3"}},
            "spec": {
                "selector": {"matchLabels": {"app": "payments"}},
                "template": {"metadata": {"labels": {"app": "payments"}}, "spec": {"image": "v3"}},
            },
        }
        self.replica_sets = [
            self._replica_set("rs-1", 1, "v1"),
            self._replica_set("rs-2", 2, "v2"),
            self._replica_set("rs-3", 3, "v3"),
            {**self._replica_set("other", 9, "x"), "metadata": {"ownerReferences": [{"uid": "someone-else"}], "annotations": {REVISION: "2"}}},
        ]

    @staticmethod
    def _replica_set(name, revision, image):
        return {
            "metadata": {
                "name": name,
                "ownerReferences": [{"uid": "dep-uid"}],
                "annotations": {REVISION: str(revision)},
            },
            "spec": {
                "template": {
                    "metadata": {"labels": {"app": "payments", "pod-template-hash": name}},
                    "spec": {"image": image},
                }
            },
        }

    def bodies(self, method):
        return [json.loads(r.content) for r in self.requests if r.method == method]

    def writes(self):
        return [r for r in self.requests if r.method != "GET"]

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.fail_with:
            outcome = self.fail_with.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        path = request.url.path
        if request.method == "GET" and path == DEPLOYMENT_PATH:
            return httpx.Response(200, json=self.deployment)
        if request.method == "GET" and path == "/apis/apps/v1/namespaces/shop/replicasets":
            return httpx.Response(200, json={"items": self.replica_sets})
        if request.method == "PATCH" and request.headers["content-type"] == JSON_PATCH:
            return self._json_patch(json.loads(request.content))
        if request.method == "PATCH":
            return httpx.Response(200, json={"kind": "ok"})
        return httpx.Response(404, json={"kind": "Status"})

    def _json_patch(self, operations):
        annotations = self.deployment["metadata"]["annotations"]
        for op in operations:
            if op["op"] == "test" and annotations[REVISION] != op["value"]:
                return httpx.Response(422, json={"kind": "Status"})
        for op in operations:
            if op["op"] == "replace":
                self.deployment["spec"]["template"] = op["value"]
            elif op["op"] == "add":
                annotations[op["path"].rsplit("/", 1)[1]] = op["value"]
        # The Deployment controller records the rollback as a new revision.
        annotations[REVISION] = str(int(annotations[REVISION]) + 1)
        return httpx.Response(200, json=self.deployment)


@pytest.fixture
def cluster():
    return FakeCluster()


@pytest.fixture
def token_file(tmp_path):
    path = tmp_path / "token"
    path.write_text("sa-token\n")
    return path


def make_settings(tmp_path, token_file, **overrides):
    catalog = tmp_path / "catalog.toml"
    catalog.write_text(CATALOG)
    values = {
        "db_path": str(tmp_path / "db.sqlite"),
        "catalog_path": str(catalog),
        "service_key": "service-key",
        "kubernetes_enabled": True,
        "kubernetes_api_url": "https://kube.test",
        "kubernetes_token_file": str(token_file),
        "kubernetes_namespaces_raw": "shop",
        "remediation_allowed_actions_raw": ALL_PAYMENTS,
        "remediation_verify_seconds": 0,
        "remediation_backoff_ms": 0,
        "remediation_max_attempts": 3,
        "remediation_max_per_window": 50,
    }
    return Settings(**{**values, **overrides})


def build(tmp_path, token_file, cluster, *, telemetry=None, **overrides):
    settings = make_settings(tmp_path, token_file, **overrides)
    store = Store(settings.db_path)
    client = KubernetesClient(settings.kubernetes_scope, transport=httpx.MockTransport(cluster.handle))
    return RemediationExecutor(settings, store, telemetry=telemetry, kubernetes=client), store


def approve(executor, recommendation, incident_id="inc-1", approved_at="2026-01-01T00:00:00+00:00", root="service:payments"):
    store = executor.store
    store.upsert_incident(incident_id, "t", "high", root, {"rule": "payments_error_rate"})
    approval = approval_of(recommendation, executor.settings, approved_at=approved_at)
    store.merge_incident(
        incident_id, {"recommendation": approval["recommendation"], "approval": approval}, status="approved"
    )


# ─── The three API calls ──────────────────────────────────────────────────────


def test_restart_patches_a_restart_annotation_onto_the_pod_template(tmp_path, token_file, cluster):
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, RESTART)

    result = run(executor)

    assert result["status"] == "executed"
    [request] = cluster.requests
    assert (request.method, request.url.path) == ("PATCH", DEPLOYMENT_PATH)
    assert request.url.host == "kube.test"
    assert request.headers["authorization"] == "Bearer sa-token"
    assert request.headers["content-type"] == STRATEGIC_MERGE_PATCH
    [body] = cluster.bodies("PATCH")
    assert list(body["spec"]["template"]["metadata"]["annotations"]) == [RESTART_ANNOTATION]
    assert result["result"]["deployment"] == "payments-api"


def test_the_review_shows_the_cluster_namespace_and_deployment_without_credentials(tmp_path, token_file):
    settings = make_settings(tmp_path, token_file, kubernetes_api_url="https://user:pw@kube.test")

    assert reviewable_recommendation(RESTART, settings)["destination"] == {
        "cluster": "https://kube.test",
        "namespace": "shop",
        "deployment": "payments-api",
    }


@pytest.mark.parametrize("moved", ["cluster", "namespace", "deployment"])
def test_a_deployment_that_moved_since_the_approval_needs_a_new_review(tmp_path, token_file, cluster, moved):
    before, store = build(tmp_path, token_file, cluster)
    approve(before, RESTART)
    revision = revision_of(store, "inc-1")
    overrides = {"kubernetes_api_url": "https://other.test"} if moved == "cluster" else {}
    moves = {"namespace": ('"shop"', '"shop-b"'), "deployment": ("payments-api", "payments-v2")}
    if moved in moves:
        catalog = tmp_path / "moved.toml"
        catalog.write_text(CATALOG.replace(*moves[moved]))
        overrides["catalog_path"] = str(catalog)
    settings = make_settings(tmp_path, token_file, kubernetes_namespaces_raw="shop,shop-b", **overrides)
    client = KubernetesClient(settings.kubernetes_scope, transport=httpx.MockTransport(cluster.handle))
    after = RemediationExecutor(settings, store, kubernetes=client)

    with pytest.raises(RemediationError, match="review it again"):
        after.execute("inc-1", "op", revision)

    assert cluster.requests == []
    assert store.get_incident("inc-1")["status"] == "recommendation_pending"


def test_scale_sets_the_replicas_through_the_scale_subresource(tmp_path, token_file, cluster):
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, SCALE)

    run(executor)

    [request] = cluster.requests
    assert (request.method, request.url.path) == ("PATCH", f"{DEPLOYMENT_PATH}/scale")
    assert request.headers["content-type"] == MERGE_PATCH
    assert cluster.bodies("PATCH") == [{"spec": {"replicas": 3}}]


def test_rollback_restores_the_newest_older_revision_of_this_deployment_only(tmp_path, token_file, cluster):
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, ROLLBACK)

    result = run(executor)

    assert result["result"] == {
        "namespace": "shop",
        "deployment": "payments-api",
        "from_revision": 3,
        "to_revision": 2,
    }
    [list_request] = [r for r in cluster.requests if r.url.path.endswith("/replicasets")]
    assert list_request.url.params["labelSelector"] == "app=payments"
    [patch] = cluster.writes()
    assert patch.headers["content-type"] == JSON_PATCH
    operations = json.loads(patch.content)
    assert operations[0] == {"op": "test", "path": "/metadata/annotations/deployment.kubernetes.io~1revision", "value": "3"}
    template = next(op["value"] for op in operations if op["op"] == "replace")
    assert template == {"metadata": {"labels": {"app": "payments"}}, "spec": {"image": "v2"}}
    stamped = next(op for op in operations if op["op"] == "add")
    assert stamped["path"] == f"/metadata/annotations/{ROLLBACK_ANNOTATION}"
    assert stamped["value"] == result["idempotency_key"]


def test_a_repeated_rollback_never_flips_back_to_the_bad_revision(tmp_path, token_file, cluster):
    # The first call landed but its answer was lost: the retry finds the approval's own key.
    executor, store = build(tmp_path, token_file, cluster)
    approve(executor, ROLLBACK)
    first = run(executor)
    store.merge_incident("inc-1", {}, status="approved")
    store.transition_status("inc-1", "approved", "approved")
    client = executor.kubernetes
    spec = executor.kubernetes_scope.targets["payments"]

    again = client.rollback(spec, first["idempotency_key"])

    assert again["already_rolled_back"] is True
    assert len(cluster.writes()) == 1
    assert cluster.deployment["spec"]["template"]["spec"]["image"] == "v2"


def test_a_rollout_that_started_meanwhile_is_not_overwritten(tmp_path, token_file, cluster):
    executor, _store = build(tmp_path, token_file, cluster)
    spec = executor.kubernetes_scope.targets["payments"]
    original = cluster._json_patch

    def racing(operations):
        cluster.deployment["metadata"]["annotations"][REVISION] = "4"  # someone rolled out after our read
        return original(operations)

    cluster._json_patch = racing

    with pytest.raises(httpx.HTTPStatusError) as caught:
        executor.kubernetes.rollback(spec, "key")

    assert caught.value.response.status_code == 422
    assert cluster.deployment["spec"]["template"]["spec"]["image"] == "v3"


def test_rollback_with_no_earlier_revision_changes_nothing(tmp_path, token_file, cluster):
    cluster.replica_sets = cluster.replica_sets[2:3]  # only the current revision exists
    executor, store = build(tmp_path, token_file, cluster)
    approve(executor, ROLLBACK)

    with pytest.raises(RemediationActionError, match="no previous revision"):
        run(executor)

    assert cluster.writes() == []
    assert store.get_incident("inc-1")["status"] == "approved"
    [event] = [e for e in store.events("inc-1") if e["kind"] == "remediation_failed"]
    assert "refused, not applied" in event["message"]
    assert len([r for r in cluster.requests if r.url.path.endswith("/replicasets")]) == 1  # not retried


# ─── Guards: nothing about approval, allowlist or scope is weaker ─────────────


def test_an_unapproved_incident_is_never_sent_to_the_cluster(tmp_path, token_file, cluster):
    executor, store = build(tmp_path, token_file, cluster)
    approve(executor, RESTART)
    store.merge_incident("inc-1", {}, status="recommendation_pending")

    with pytest.raises(RemediationError, match="requires an approved recommendation"):
        run(executor)

    assert cluster.requests == []


def test_pressing_execute_twice_calls_the_cluster_once(tmp_path, token_file, cluster):
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, RESTART)

    first = run(executor)
    second = run(executor)

    assert second["status"] == "already_executed"
    assert second["idempotency_key"] == first["idempotency_key"]
    assert len(cluster.requests) == 1


def test_a_dry_run_sends_nothing_and_says_what_it_would_do(tmp_path, token_file, cluster):
    executor, store = build(tmp_path, token_file, cluster, remediation_dry_run=True)
    approve(executor, SCALE)

    result = run(executor)

    assert result["status"] == "dry_run"
    assert result["result"] == {
        "endpoint": f"https://kube.test{DEPLOYMENT_PATH}/scale",
        "payload": {"replicas": 3},
    }
    assert cluster.requests == []
    assert store.get_incident("inc-1")["status"] == "approved"


@pytest.mark.parametrize("recommendation", [RESTART, SCALE, ROLLBACK])
def test_every_action_must_be_listed_in_the_allowlist(tmp_path, token_file, cluster, recommendation):
    others = [a for a in ALL_PAYMENTS.split(",") if not a.endswith(recommendation["action"])]
    executor, _ = build(
        tmp_path, token_file, cluster, remediation_allowed_actions_raw=",".join(others)
    )
    approve(executor, recommendation)

    with pytest.raises(RemediationError, match="is not permitted by AEGIS_REMEDIATION_ALLOWED_ACTIONS"):
        run(executor)

    assert cluster.requests == []


def test_the_default_allowlist_never_includes_a_kubernetes_action(tmp_path, token_file):
    settings = make_settings(tmp_path, token_file, remediation_allowed_actions_raw=Settings().remediation_allowed_actions_raw)

    assert not [pair for pair in settings.remediation_allowed_actions if pair[1].endswith("_deployment")]
    assert not [pair for pair in Settings().remediation_allowed_actions if pair[1].endswith("_deployment")]


def test_kubernetes_actions_are_refused_while_the_feature_is_off():
    with pytest.raises(RemediationError, match="Kubernetes remediation is off"):
        RemediationExecutor.validate_recommendation(RESTART, {}, None)


def test_the_namespace_comes_from_the_catalog_and_must_be_allowed(tmp_path, token_file, cluster):
    # ledger lives in "billing", which AEGIS_KUBERNETES_NAMESPACES does not list.
    scope = make_settings(tmp_path, token_file).kubernetes_scope
    recommendation = {"action": "restart_deployment", "target": "ledger", "parameters": {}}

    with pytest.raises(RemediationError, match="Namespace billing is outside AEGIS_KUBERNETES_NAMESPACES"):
        RemediationExecutor.validate_recommendation(recommendation, {}, scope)


@pytest.mark.parametrize(
    "extra",
    [{"deployment": "kube-dns"}, {"namespace": "kube-system"}, {"name": "../../secrets"}],
)
def test_a_recommendation_cannot_name_a_deployment_or_namespace(tmp_path, token_file, cluster, extra):
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, {**RESTART, "parameters": extra})

    run(executor)

    [request] = cluster.requests
    assert request.url.path == DEPLOYMENT_PATH


@pytest.mark.parametrize("target", ["kube-dns", "../payments", None, ["payments"]])
def test_a_target_outside_the_catalog_is_refused(tmp_path, token_file, target):
    scope = make_settings(tmp_path, token_file).kubernetes_scope

    with pytest.raises(RemediationError, match="outside the Kubernetes allowlist"):
        RemediationExecutor.validate_recommendation({**RESTART, "target": target}, {}, scope)


@pytest.mark.parametrize("replicas", [0, 4, -1, 2.5, "many", True, None, [3]])
def test_scale_stays_within_the_configured_bounds(tmp_path, token_file, cluster, replicas):
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, {**SCALE, "parameters": {"replicas": replicas}})

    with pytest.raises(RemediationError, match="Deployment scale must be"):
        run(executor)

    assert cluster.requests == []


def test_scale_bounds_are_settings(tmp_path, token_file, cluster):
    executor, _ = build(
        tmp_path, token_file, cluster, kubernetes_min_replicas=2, kubernetes_max_replicas=6
    )
    approve(executor, {**SCALE, "parameters": {"replicas": 6}})

    run(executor)

    assert cluster.bodies("PATCH") == [{"spec": {"replicas": 6}}]
    with pytest.raises(RemediationError, match="between 2 and 6"):
        RemediationExecutor.validate_recommendation(
            {**SCALE, "parameters": {"replicas": 1}}, {}, executor.kubernetes_scope
        )


def test_the_demo_service_actions_are_unchanged_by_the_kubernetes_ones():
    scope = None
    action, target = RemediationExecutor.validate_recommendation(
        {"action": "scale_simulation", "target": "checkout", "parameters": {"replicas": 2}}, None, scope
    )

    assert (action, target) == ("scale_simulation", "checkout")
    with pytest.raises(RemediationError, match="between 1 and 3"):
        RemediationExecutor.validate_recommendation(
            {"action": "scale_simulation", "target": "checkout", "parameters": {"replicas": 4}}
        )


# ─── Failures: the existing retry, 502 and escalation behaviour carries over ──


def status(code):
    return httpx.Response(code, json={"kind": "Status", "message": "secret detail"})


def test_a_server_error_is_retried_and_then_succeeds(tmp_path, token_file, cluster):
    cluster.fail_with = [status(503)]
    executor, _ = build(tmp_path, token_file, cluster)
    approve(executor, RESTART)

    result = run(executor)

    assert result["attempts"] == 2
    assert len(cluster.requests) == 2


def test_a_forbidden_answer_is_not_retried_and_leaves_the_incident_approved(tmp_path, token_file, cluster):
    cluster.fail_with = [status(403)]
    executor, store = build(tmp_path, token_file, cluster)
    approve(executor, RESTART)

    with pytest.raises(RemediationActionError) as caught:
        run(executor)

    assert caught.value.status_code == 502
    assert "rejected, not applied" in str(caught.value)
    assert "secret detail" not in str(caught.value)
    assert len(cluster.requests) == 1
    assert store.get_incident("inc-1")["status"] == "approved"


def test_a_timeout_may_have_applied_so_it_is_not_repeated_blindly(tmp_path, token_file, cluster):
    cluster.fail_with = [httpx.ReadTimeout("slow")] * 3
    executor, store = build(tmp_path, token_file, cluster)
    approve(executor, RESTART)

    with pytest.raises(RemediationActionError, match="may have been applied"):
        run(executor)

    [execution] = store.executions("inc-1")
    assert execution["state"] == "unknown"


def test_an_unreadable_service_account_token_sends_nothing(tmp_path, cluster):
    executor, _ = build(tmp_path, tmp_path / "missing-token", cluster)
    approve(executor, RESTART)

    with pytest.raises(RemediationActionError, match="cannot read the ServiceAccount token"):
        run(executor)

    assert cluster.requests == []


class Telemetry:
    def __init__(self, value):
        self.value = value

    def prometheus_query(self, query):
        return {"query": query, "value": self.value}


def test_verification_runs_after_a_kubernetes_action_and_escalates_when_the_signal_persists(
    tmp_path, token_file, cluster
):
    executor, store = build(
        tmp_path,
        token_file,
        cluster,
        telemetry=Telemetry(0.5),  # the error rate is still far above its 0.05 threshold
        remediation_verify_seconds=2,
        remediation_verify_interval=1,
    )
    executor._stop.wait = lambda seconds: False  # type: ignore[method-assign]
    approve(executor, RESTART)

    result = run(executor)
    executor.close()  # waits for the verification thread

    assert result["verification"] == "verifying"
    incident = store.get_incident("inc-1")
    assert incident["data"]["remediation"]["verification"]["state"] == "failed"
    assert incident["severity"] == "critical"
    assert "remediation_escalated" in [e["kind"] for e in store.events("inc-1")]


def test_a_cleared_signal_verifies_a_kubernetes_action(tmp_path, token_file, cluster):
    executor, store = build(tmp_path, token_file, cluster, telemetry=Telemetry(0.0), remediation_verify_seconds=2)
    executor._stop.wait = lambda seconds: False  # type: ignore[method-assign]
    approve(executor, ROLLBACK)

    run(executor)
    executor.close()

    assert store.get_incident("inc-1")["data"]["remediation"]["verification"]["state"] == "verified"


def test_the_audit_entry_names_the_kubernetes_action(tmp_path, token_file, cluster):
    audit = []
    settings = make_settings(tmp_path, token_file)
    store = Store(settings.db_path)
    client = KubernetesClient(settings.kubernetes_scope, transport=httpx.MockTransport(cluster.handle))
    executor = RemediationExecutor(settings, store, audit=lambda kind, detail: audit.append((kind, detail)), kubernetes=client)
    approve(executor, SCALE)

    run(executor, "inc-1", "alice")

    [(kind, detail)] = audit
    assert kind == "execute"
    assert (detail["approver"], detail["remediation_action"], detail["target"]) == ("alice", "scale_deployment", "payments")


# ─── Settings ─────────────────────────────────────────────────────────────────


def test_kubernetes_remediation_is_off_by_default():
    settings = Settings()

    assert settings.kubernetes_enabled is False
    assert settings.kubernetes_scope is None
    assert settings.kubernetes_namespaces == ()
    assert (settings.kubernetes_min_replicas, settings.kubernetes_max_replicas) == (1, 3)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"kubernetes_namespaces_raw": ""}, "AEGIS_KUBERNETES_NAMESPACES must list at least one namespace"),
        ({"kubernetes_namespaces_raw": "shop,../x"}, "AEGIS_KUBERNETES_NAMESPACES entry '../x'"),
        ({"kubernetes_api_url": "http://kube.example"}, "AEGIS_KUBERNETES_API_URL must use https"),
        ({"kubernetes_min_replicas": 4}, "MIN_REPLICAS must not exceed AEGIS_KUBERNETES_MAX_REPLICAS"),
        ({"kubernetes_min_replicas": 0}, "AEGIS_KUBERNETES_MIN_REPLICAS must be at least 1"),
        ({"kubernetes_enabled": "maybe"}, "AEGIS_KUBERNETES_ENABLED must be true or false"),
        ({"kubernetes_token_file": " "}, "AEGIS_KUBERNETES_TOKEN_FILE"),
        (
            {"kubernetes_enabled": False},
            "'payments:restart_deployment' needs AEGIS_KUBERNETES_ENABLED=true",
        ),
        (
            {"remediation_allowed_actions_raw": "checkout:restart_deployment"},
            "'checkout:restart_deployment' must name a catalog service with a kubernetes entry",
        ),
        (
            {"remediation_allowed_actions_raw": "ledger:restart_deployment"},
            "namespace 'billing' is not in AEGIS_KUBERNETES_NAMESPACES",
        ),
    ],
)
def test_a_misconfigured_kubernetes_setup_fails_at_startup(tmp_path, token_file, overrides, message):
    with pytest.raises(SettingsError, match=re.escape(message)):
        make_settings(tmp_path, token_file, **overrides)


def test_the_environment_configures_it(tmp_path, token_file, monkeypatch):
    catalog = tmp_path / "catalog.toml"
    catalog.write_text(CATALOG)
    for name, value in {
        "AEGIS_CATALOG_PATH": str(catalog),
        "AEGIS_KUBERNETES_ENABLED": "true",
        "AEGIS_KUBERNETES_NAMESPACES": " shop , billing ",
        "AEGIS_KUBERNETES_MAX_REPLICAS": "8",
        "AEGIS_REMEDIATION_ALLOWED_ACTIONS": "ledger:scale_deployment",
    }.items():
        monkeypatch.setenv(name, value)

    settings = Settings()

    assert settings.kubernetes_namespaces == ("shop", "billing")
    assert settings.kubernetes_scope.max_replicas == 8
    assert settings.remediation_allowed_actions == frozenset({("ledger", "scale_deployment")})


# ─── Catalog and investigator ─────────────────────────────────────────────────


def catalog_with(tmp_path, text):
    path = tmp_path / "c.toml"
    path.write_text(text)
    return load_catalog(str(path))


def test_the_catalog_names_each_services_deployment(tmp_path):
    catalog = catalog_with(tmp_path, CATALOG)

    assert {name: (s.namespace, s.deployment) for name, s in catalog.kubernetes_targets.items()} == {
        "payments": ("shop", "payments-api"),
        "ledger": ("billing", "ledger-api"),
    }


@pytest.mark.parametrize("value", ["../x", "Shop", "a/b", "a b", "", "-a", "x" * 64])
def test_a_namespace_or_deployment_name_must_be_a_dns_label(tmp_path, value):
    for field in ("namespace", "deployment"):
        text = CATALOG.replace(f'{field} = "shop"' if field == "namespace" else 'deployment = "payments-api"', f'{field} = "{value}"', 1)

        with pytest.raises(CatalogError, match=field):
            catalog_with(tmp_path, text)


@pytest.mark.parametrize(
    ("cause", "message"),
    [
        ('action = "restart_deployment"', "needs a target service"),
        ('action = "restart_deployment"\ntarget = "nowhere"', "unknown target service"),
        ('action = "scale_deployment"\ntarget = "payments"', "needs replicas"),
        ('action = "restart_deployment"\ntarget = "payments"\nreplicas = 2', "replicas only applies"),
        ('action = "restart_deployment"\ntarget = "payments"\nfault = "cpu"', "takes no fault"),
        ('action = "reboot_node"\ntarget = "payments"', "action"),
    ],
)
def test_a_deployment_action_in_the_catalog_must_be_complete(tmp_path, cause, message):
    text = CATALOG.replace('action = "rollback_deployment"\ntarget = "payments"', cause)

    with pytest.raises(CatalogError, match=message):
        catalog_with(tmp_path, text)


def test_a_deployment_action_needs_a_service_with_a_kubernetes_entry(tmp_path):
    text = CATALOG.replace('[services.kubernetes]\nnamespace = "shop"\ndeployment = "payments-api"\n', "")

    with pytest.raises(CatalogError, match="needs target 'payments' to have a kubernetes entry"):
        catalog_with(tmp_path, text)


def test_the_deterministic_investigator_proposes_the_catalogs_deployment_action(tmp_path, token_file):
    settings = make_settings(tmp_path, token_file)

    _, _, recommendation = AgentInvestigator._generate_recommendation(
        "service:payments", ["payments_error_rate"], settings.catalog
    )

    assert recommendation is not None
    assert recommendation.model_dump(mode="json") == {
        "action": "rollback_deployment",
        "target": "payments",
        "parameters": {},
        "reason": "Roll back to the previous revision of the payments deployment after an operator confirms the evidence.",
    }
    # A cause without an automated fix stays advisory.
    assert AgentInvestigator._generate_recommendation("service:ledger", [], settings.catalog)[2] is None


def test_a_scale_cause_proposes_its_replica_count(tmp_path, token_file):
    text = CATALOG.replace(
        'action = "rollback_deployment"\ntarget = "payments"', 'action = "scale_deployment"\ntarget = "payments"\nreplicas = 3'
    )
    catalog = catalog_with(tmp_path, text)

    _, _, recommendation = AgentInvestigator._generate_recommendation("service:payments", [], catalog)

    assert recommendation.parameters == {"replicas": 3}


def agent_for(tmp_path, token_file, **overrides):
    settings = make_settings(tmp_path, token_file, **overrides)
    return AgentInvestigator(settings, Store(settings.db_path), Telemetry(0.0))


def test_the_model_is_only_offered_the_allowlisted_kubernetes_fixes(tmp_path, token_file):
    rule = agent_for(tmp_path, token_file, remediation_allowed_actions_raw="payments:restart_deployment")._recommendation_rule()

    assert "payments:restart_deployment" in rule
    assert "rollback_deployment" not in rule
    assert "scale_deployment" not in rule.replace("scale_deployment needs", "")


@pytest.mark.parametrize(
    "recommendation",
    [
        {"action": "restart_deployment", "target": "kube-dns", "parameters": {}},
        {"action": "restart_deployment", "target": "ledger", "parameters": {}},
        {"action": "scale_deployment", "target": "payments", "parameters": {"replicas": 50}},
    ],
)
def test_a_model_proposal_outside_the_scope_is_rejected_before_it_is_stored(tmp_path, token_file, recommendation):
    scope = make_settings(tmp_path, token_file).kubernetes_scope

    with pytest.raises(RemediationError):
        RemediationExecutor.validate_recommendation(recommendation, {}, scope)
