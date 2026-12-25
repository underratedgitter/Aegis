"""Read-only pod diagnostics against a fake Kubernetes API. Nothing here reaches a cluster."""

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from aegis import kube_diagnostics
from aegis.agent import AgentInvestigator
from aegis.alertmanager import map_alert
from aegis.catalog import KubernetesSpec
from aegis.kube_diagnostics import DiagnosticsScope, KubernetesDiagnostics
from aegis.models import AlertmanagerAlert, Investigation, KubernetesReport
from aegis.settings import Settings
from aegis.storage import Store

FIXTURES = json.loads((Path(__file__).parent / "fixtures/kubernetes/diagnostics.json").read_text())
APPS = "/apis/apps/v1/namespaces/shop"
CORE = "/api/v1/namespaces/shop"

CATALOG = """
[[services]]
name = "checkout"
liveness = "checkout_down"
kubernetes = { namespace = "shop", deployment = "checkout" }

[[services]]
name = "ledger"
liveness = "ledger_down"
kubernetes = { namespace = "finance", deployment = "ledger" }

[[signals]]
name = "checkout_down"
title = "Checkout is down"
severity = "high"
service = "checkout"
cause = "service:checkout"
query = "checkout_absent"
threshold = 0.5

[[signals]]
name = "ledger_down"
title = "Ledger is down"
severity = "high"
service = "ledger"
cause = "service:ledger"
query = "ledger_absent"
threshold = 0.5

[[causes]]
key = "service:checkout"
hypothesis = "Checkout is failing."

[[causes]]
key = "service:ledger"
hypothesis = "Ledger is failing."
"""


class FakeAPI:
    """Answers the four reads and keeps every request, so a test can see nothing else is asked."""

    def __init__(self, *pods, answers=None):
        self.requests: list[httpx.Request] = []
        self.answers = {
            f"{APPS}/deployments/checkout": FIXTURES["deployment"],
            f"{APPS}/replicasets": FIXTURES["replicasets"],
            f"{CORE}/pods": {"items": [FIXTURES["pods"][name] for name in pods]},
            f"{CORE}/events": FIXTURES["events"],
            **(answers or {}),
        }

    def __call__(self, request):
        self.requests.append(request)
        answer = self.answers[request.url.path]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, int):
            return httpx.Response(answer, json={"message": "secret detail from the server"})
        return httpx.Response(200, content=answer if isinstance(answer, bytes) else json.dumps(answer))


@pytest.fixture
def token(tmp_path):
    path = tmp_path / "token"
    path.write_text("test-token\n")
    return path


@pytest.fixture
def diagnose(token):
    def run(api, service="checkout"):
        scope = DiagnosticsScope(
            targets={"checkout": KubernetesSpec(namespace="shop", deployment="checkout")},
            api_url="https://kubernetes.test",
            token_file=str(token),
            ca_file="",
            timeout_seconds=1,
        )
        return KubernetesDiagnostics(scope, transport=httpx.MockTransport(api)).diagnose(service)

    return run


@pytest.mark.parametrize(
    ("pod", "condition", "shown", "at"),
    [
        ("crash_loop", "CrashLoopBackOff", "code 1, reason Error", "2026-01-01T00:05:00Z"),
        ("oom_killed", "OOMKilled", "memory limit: 256Mi", "2026-01-01T00:06:00Z"),
        ("image_pull_backoff", "ImagePullBackOff", "shop/checkout:9.9", "2026-01-01T00:00:00Z"),
        ("err_image_pull", "ErrImagePull", "pull failed", "2026-01-01T00:00:00Z"),
        ("unschedulable", "Unschedulable", "3 Insufficient memory", "2026-01-01T00:02:00Z"),
        ("pending", "Pending", "ContainerCreating", "2026-01-01T00:00:00Z"),
    ],
)
def test_each_condition_is_reported_with_its_evidence(diagnose, pod, condition, shown, at):
    report = diagnose(FakeAPI(pod))

    (finding,) = report.findings
    assert (finding.condition, finding.observed_at) == (condition, at)
    assert (finding.workload, finding.namespace) == ("deployment/checkout", "shop")
    assert finding.resource.startswith(f"pod/{FIXTURES['pods'][pod]['metadata']['name']}")
    assert any(shown in line for line in finding.evidence)
    assert any(line.startswith("event BackOff (2026-01-01T00:05:30Z)") for line in finding.evidence)
    assert finding.next_steps


def test_only_read_requests_are_made_and_only_in_the_mapped_namespace(diagnose):
    api = FakeAPI("crash_loop")

    diagnose(api)

    assert {request.method for request in api.requests} == {"GET"}
    assert [request.url.path for request in api.requests] == [
        f"{APPS}/deployments/checkout",
        f"{APPS}/replicasets",
        f"{CORE}/pods",
        f"{CORE}/events",
    ]
    assert api.requests[2].url.params["labelSelector"] == "app=checkout"
    assert api.requests[2].url.params["limit"] == str(kube_diagnostics.MAX_ITEMS)
    assert api.requests[3].url.params["fieldSelector"] == "involvedObject.kind=Pod,involvedObject.name=checkout-crash"


def test_pods_of_another_workload_are_ignored(diagnose):
    report = diagnose(FakeAPI("another_workload", "healthy"))

    assert report.findings == []
    assert "in 1 pods" in report.notes[0]


def test_credentials_and_the_pod_spec_never_reach_the_report(diagnose):
    report = diagnose(FakeAPI("err_image_pull")).model_dump_json()

    assert "swordfish" not in report and "abc123secretvalue" not in report
    assert "hunter2-from-pod-spec" not in report and "test-token" not in report


def test_normal_events_are_left_out_and_long_messages_are_clipped(diagnose):
    events = {"items": [*FIXTURES["events"]["items"], {"type": "Warning", "reason": "Long", "message": "x " * 900}]}

    report = diagnose(FakeAPI("crash_loop", answers={f"{CORE}/events": events}))

    lines = [line for line in report.findings[0].evidence if line.startswith("event ")]
    assert not any("Scheduled" in line for line in lines)
    assert max(len(line) for line in lines) < kube_diagnostics.TEXT_CHARS + 100


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (403, "HTTP 403"),
        (404, "HTTP 404"),
        (302, "HTTP 302"),
        (httpx.ConnectTimeout("slow"), "ConnectTimeout"),
        (b"[1]", "other than an object"),
        (b"not json", "could not be understood"),
        ({"items": [{"metadata": None}]}, "could not be understood"),
        (b" " * (kube_diagnostics.MAX_RESPONSE_BYTES + 1), "larger than Aegis reads"),
    ],
)
def test_a_failed_read_is_unknown_not_healthy(diagnose, answer, reason):
    report = diagnose(FakeAPI("crash_loop", answers={f"{CORE}/pods": answer}))

    assert report.findings == []
    (note,) = report.notes
    assert note.startswith("Pod state is unknown") and reason in note
    assert "secret detail" not in note


def test_unreadable_events_keep_the_finding(diagnose):
    report = diagnose(FakeAPI("crash_loop", answers={f"{CORE}/events": 403}))

    assert report.findings[0].condition == "CrashLoopBackOff"
    assert report.notes == ["Events of pod checkout-crash are unknown: the API server answered HTTP 403."]


def test_a_missing_token_is_unknown_and_no_request_is_made(diagnose, token):
    token.unlink()
    api = FakeAPI("crash_loop")

    report = diagnose(api)

    assert api.requests == [] and "token" in report.notes[0]


def test_a_selector_that_is_not_a_label_is_never_sent(diagnose):
    deployment = {"metadata": {"uid": "dep-1"}, "spec": {"selector": {"matchLabels": {"app": "a,env=b"}}}}
    api = FakeAPI(answers={f"{APPS}/deployments/checkout": deployment})

    report = diagnose(api)

    assert len(api.requests) == 1 and "matchLabels" in report.notes[0]


def test_findings_and_event_reads_are_bounded(diagnose):
    pods = []
    for number in range(30):
        pod = json.loads(json.dumps(FIXTURES["pods"]["crash_loop"]))
        pod["metadata"]["name"] = f"checkout-{number}"
        pods.append(pod)
    api = FakeAPI(answers={f"{CORE}/pods": {"items": pods, "metadata": {"continue": "more"}}})

    report = diagnose(api)

    assert len(report.findings) == kube_diagnostics.MAX_FINDINGS
    assert len(api.requests) == 3 + kube_diagnostics.MAX_EVENT_PODS
    assert any("20 more findings" in note for note in report.notes)
    assert any("some pods may be missing" in note for note in report.notes)


def altered(name, **status):
    pod = json.loads(json.dumps(FIXTURES["pods"][name]))
    pod["status"].update(status)
    return pod


def listing(*pods, **metadata):
    return {f"{CORE}/pods": {"items": list(pods), "metadata": metadata}}


def test_an_evicted_pod_is_reported(diagnose):
    pod = altered("healthy", phase="Failed", reason="Evicted", message="low on memory", containerStatuses=[])

    (finding,) = diagnose(FakeAPI(answers=listing(pod))).findings

    assert finding.condition == "Evicted" and any("low on memory" in line for line in finding.evidence)


def test_an_eviction_is_dated_when_it_happened_not_when_the_pod_was_created(diagnose):
    disrupted = {"type": "DisruptionTarget", "status": "True", "lastTransitionTime": "2026-01-01T00:06:00Z"}
    pod = altered(
        "healthy", phase="Failed", reason="Evicted", containerStatuses=[], conditions=[disrupted]
    )

    (finding,) = diagnose(FakeAPI(answers=listing(pod))).findings

    assert finding.observed_at == "2026-01-01T00:06:00Z"


def test_an_eviction_with_no_known_time_is_not_taken_for_an_old_one(investigate):
    pod = altered("healthy", phase="Failed", reason="Evicted", containerStatuses=[], conditions=[])

    result = investigate(FakeAPI(answers=listing(pod)))

    assert result["confidence"] == "medium"


def test_a_zero_alert_start_time_does_not_lose_the_investigation(investigate):
    result = investigate(FakeAPI(answers=listing(altered("oom_killed"))), starts_at="0001-01-01T00:00:00Z")

    assert result["kubernetes"][0]["findings"]


def test_evicted_remnants_do_not_hide_a_pod_that_is_failing_now(diagnose):
    evicted = [altered("healthy", phase="Failed", reason="Evicted", containerStatuses=[]) for _ in range(12)]
    waiting = {"reason": "CrashLoopBackOff"}
    failing = altered("healthy", containerStatuses=[{"name": "api", "state": {"waiting": waiting}}])

    report = diagnose(FakeAPI(answers=listing(*evicted, failing)))

    assert report.findings[0].condition == "CrashLoopBackOff"


def test_a_container_that_keeps_exiting_is_reported_between_restarts(diagnose):
    ended = {"exitCode": 2, "reason": "Error", "finishedAt": "2026-01-01T00:00:00Z"}
    container = {"name": "api", "restartCount": 7, "state": {"terminated": ended}}

    (finding,) = diagnose(FakeAPI(answers=listing(altered("healthy", containerStatuses=[container])))).findings

    assert finding.condition == "RepeatedExits" and "restarts: 7" in finding.evidence


def test_pods_the_deployment_cannot_create_are_reported(diagnose):
    deployment = json.loads(json.dumps(FIXTURES["deployment"]))
    deployment["status"] = {
        "conditions": [
            {"type": "ReplicaFailure", "status": "True", "reason": "FailedCreate", "message": "exceeded quota"}
        ]
    }

    report = diagnose(FakeAPI(answers={f"{APPS}/deployments/checkout": deployment, **listing()}))

    (finding,) = report.findings
    assert finding.condition == "ReplicaFailure" and "exceeded quota" in finding.evidence[0]


def test_a_truncated_list_does_not_claim_there_are_no_pods(diagnose):
    report = diagnose(FakeAPI(answers=listing(**{"continue": "more"})))

    assert not any("has no pods" in note for note in report.notes)


def test_a_pod_that_was_just_created_is_not_reported_as_pending(diagnose):
    pod = json.loads(json.dumps(FIXTURES["pods"]["pending"]))
    pod["metadata"]["creationTimestamp"] = datetime.now(UTC).isoformat()

    assert diagnose(FakeAPI(answers=listing(pod))).findings == []


def test_an_old_kill_does_not_raise_confidence(investigate):
    pod = altered("oom_killed")
    ended = pod["status"]["containerStatuses"][0]["lastState"]["terminated"]
    ended["finishedAt"] = "2025-12-01T00:00:00Z"

    result = investigate(FakeAPI(answers=listing(pod)))

    assert result["kubernetes"][0]["findings"] and result["confidence"] == "low"


def test_no_more_than_two_services_are_read_the_fix_target_first(tmp_path):
    names = ["alpha", "beta", "gamma"]
    catalog = "".join(
        f'[[services]]\nname = "{name}"\nliveness = "{name}_down"\n'
        f'kubernetes = {{ namespace = "shop", deployment = "{name}" }}\n'
        f'[[signals]]\nname = "{name}_down"\ntitle = "{name} is down"\nseverity = "high"\n'
        f'service = "{name}"\ncause = "service:gamma"\nquery = "{name}_absent"\nthreshold = 0.5\n'
        for name in names
    )
    catalog += '[[causes]]\nkey = "service:gamma"\nhypothesis = "Gamma is failing."\n'
    catalog += 'target = "gamma"\naction = "restart_deployment"\n'
    (tmp_path / "catalog.toml").write_text(catalog)
    (tmp_path / "runbooks").mkdir()
    settings = Settings(
        db_path=str(tmp_path / "aegis.db"),
        catalog_path=str(tmp_path / "catalog.toml"),
        runbook_dir=str(tmp_path / "runbooks"),
        ai_provider="none",
    )
    read = []

    class Diagnostics:
        def diagnose(self, service, deadline=None):
            read.append(service)
            return KubernetesReport(service=service, namespace="shop", workload=service, checked_at="now")

    store = Store(settings.db_path)
    store.upsert_incident("inc-1", "Gamma is down", "high", "service:gamma", {})

    AgentInvestigator(settings, store, Telemetry(), diagnostics=Diagnostics()).investigate("inc-1")

    store.close()
    assert read == ["gamma", "alpha"]


def test_a_service_outside_the_scope_reads_nothing(diagnose):
    api = FakeAPI()

    assert diagnose(api, "ledger") is None
    assert api.requests == []


class Telemetry:
    def prometheus_query(self, query):
        return {"query": query, "value": 0.0, "source": "prometheus"}

    def recent_logs(self, service=None, limit=30):
        return []


@pytest.fixture
def investigate(tmp_path, token):
    (tmp_path / "catalog.toml").write_text(CATALOG)
    (tmp_path / "runbooks").mkdir()
    store = Store(str(tmp_path / "aegis.db"))

    def run(api, service="checkout", enabled=True, starts_at="2026-01-01T00:00:00Z"):
        settings = Settings(
            db_path=str(tmp_path / "aegis.db"),
            catalog_path=str(tmp_path / "catalog.toml"),
            runbook_dir=str(tmp_path / "runbooks"),
            ai_provider="none",
            kubernetes_diagnostics_enabled=enabled,
            kubernetes_diagnostics_namespaces_raw="shop",
            kubernetes_token_file=str(token),
            kubernetes_api_url="https://kubernetes.test",
        )
        diagnostics = None
        if settings.kubernetes_diagnostics_scope:
            diagnostics = KubernetesDiagnostics(
                settings.kubernetes_diagnostics_scope, transport=httpx.MockTransport(api)
            )
        mapped = map_alert(
            AlertmanagerAlert(
                status="firing",
                labels={"alertname": "PodCrashLooping", "service": service, "namespace": "kube-system"},
                annotations={},
                startsAt=starts_at,
            )
        )
        assert mapped is not None
        store.record_alert(
            "inc-1", mapped.title, mapped.severity, mapped.root, mapped.evidence, mapped.instance, reopen_seconds=0
        )
        investigator = AgentInvestigator(settings, store, Telemetry(), diagnostics=diagnostics)
        result = investigator.investigate("inc-1")
        Investigation.model_validate(result)
        return result

    yield run
    store.close()


def test_an_alert_investigation_carries_the_findings_and_stays_advisory(investigate):
    result = investigate(FakeAPI("crash_loop"))

    (report,) = result["kubernetes"]
    assert report["findings"][0]["condition"] == "CrashLoopBackOff"
    (seen,) = [item for item in result["evidence"] if item["source"] == "kubernetes"]
    assert (seen["label"], seen["detail"]) == ("deployment shop/checkout", "Kubernetes shows CrashLoopBackOff.")
    # Past hypotheses reach the AI provider through incident memory; cluster data must not.
    assert "Kubernetes" not in result["hypothesis"] and "shop" not in result["hypothesis"]
    assert result["confidence"] == "medium" and result["recommendation"] is None
    assert "get_kubernetes_state" in result["tools_used"]


def test_a_service_mapped_outside_the_allowed_namespaces_is_not_read(investigate):
    api = FakeAPI()

    result = investigate(api, service="ledger")

    assert api.requests == [] and result["kubernetes"] == []
    assert any("no Deployment in an allowed namespace" in unknown for unknown in result["unknowns"])


def test_with_diagnostics_off_nothing_is_read(investigate):
    api = FakeAPI()

    result = investigate(api, enabled=False)

    assert api.requests == [] and result.get("kubernetes") in (None, [])
    assert "get_kubernetes_state" not in result["tools_used"]


def test_a_detected_incident_reads_the_services_of_its_cause(tmp_path, token):
    (tmp_path / "catalog.toml").write_text(CATALOG)
    (tmp_path / "runbooks").mkdir()
    settings = Settings(
        db_path=str(tmp_path / "aegis.db"),
        catalog_path=str(tmp_path / "catalog.toml"),
        runbook_dir=str(tmp_path / "runbooks"),
        ai_provider="none",
        kubernetes_diagnostics_enabled=True,
        kubernetes_diagnostics_namespaces_raw="shop",
        kubernetes_token_file=str(token),
        kubernetes_api_url="https://kubernetes.test",
    )
    scope = settings.kubernetes_diagnostics_scope
    assert scope is not None
    api = FakeAPI("oom_killed")
    store = Store(settings.db_path)
    store.upsert_incident("inc-1", "Checkout is down", "high", "service:checkout", {})
    diagnostics = KubernetesDiagnostics(scope, transport=httpx.MockTransport(api))

    result = AgentInvestigator(settings, store, Telemetry(), diagnostics=diagnostics).investigate("inc-1")

    store.close()
    (report,) = result["kubernetes"]
    assert (report["service"], report["findings"][0]["condition"]) == ("checkout", "OOMKilled")


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({}, "AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES must list"),
        ({"kubernetes_diagnostics_namespaces_raw": "Shop/x"}, "must be a Kubernetes namespace name"),
        (
            {"kubernetes_diagnostics_namespaces_raw": "shop", "kubernetes_api_url": "http://api.example.com"},
            "AEGIS_KUBERNETES_API_URL",
        ),
    ],
)
def test_bad_diagnostics_settings_stop_the_start(changes, problem):
    with pytest.raises(ValueError, match=problem):
        Settings(kubernetes_diagnostics_enabled=True, **changes)


def test_diagnostics_and_remediation_switches_do_not_turn_each_other_on():
    diagnosing = Settings(kubernetes_diagnostics_enabled=True, kubernetes_diagnostics_namespaces_raw="shop")
    remediating = Settings(kubernetes_enabled=True, kubernetes_namespaces_raw="shop")

    assert diagnosing.kubernetes_scope is None
    assert not [pair for pair in diagnosing.remediation_allowed_actions if pair[1].endswith("_deployment")]
    assert remediating.kubernetes_diagnostics_scope is None
