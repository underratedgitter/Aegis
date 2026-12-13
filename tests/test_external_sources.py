"""Datadog and CloudWatch as telemetry sources: signed or keyed reads that never turn a failure into zero."""

import json
import logging
import textwrap

import httpx
import pytest

from aegis import external_sources
from aegis.external_sources import CloudWatchSource, DatadogSource, sigv4_authorization
from aegis.incidents import IncidentEngine
from aegis.settings import Settings, SettingsError
from aegis.storage import Store
from aegis.telemetry import Telemetry, query_source

DATADOG = {
    "datadog_api_key": "dd-api-secret",
    "datadog_app_key": "dd-app-secret",
    "datadog_url": "https://api.datadoghq.test",
}
CLOUDWATCH = {
    "cloudwatch_region": "eu-west-1",
    "cloudwatch_access_key_id": "AKIDEXAMPLE",
    "cloudwatch_secret_access_key": "aws-secret-key-value",
}


def _client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def _datadog(handler, **overrides):
    return DatadogSource(Settings(**DATADOG, **overrides), _client(handler))


def _cloudwatch(handler, **overrides):
    return CloudWatchSource(Settings(**CLOUDWATCH, **overrides), _client(handler))


@pytest.fixture(autouse=True)
def _fixed_clock(monkeypatch):
    monkeypatch.setattr(external_sources.time, "time", lambda: 1_700_000_000.0)


# ─── SigV4 ──────────────────────────────────────────────────────────────────


def test_sigv4_matches_the_published_get_vanilla_vector():
    # AWS Signature Version 4 test suite, "get-vanilla".
    authorization = sigv4_authorization(
        method="GET",
        host="example.amazonaws.com",
        path="/",
        headers={"X-Amz-Date": "20150830T123600Z"},
        body=b"",
        region="us-east-1",
        service="service",
        access_key="AKIDEXAMPLE",
        secret_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
    )

    assert authorization == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
        "SignedHeaders=host;x-amz-date, "
        "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    )


# ─── Datadog ────────────────────────────────────────────────────────────────


def test_datadog_reads_the_newest_point_with_both_keys():
    seen = {}

    def handler(request):
        seen["request"] = request
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "series": [{"scope": "service:pay", "pointlist": [[1.0, 0.1], [2.0, 0.25], [3.0, None]]}],
            },
        )

    result = _datadog(handler).query("avg:errors{service:pay}")

    request = seen["request"]
    assert request.url.path == "/api/v1/query"
    assert request.url.params["query"] == "avg:errors{service:pay}"
    assert int(request.url.params["to"]) - int(request.url.params["from"]) == 300
    assert request.headers["DD-API-KEY"] == "dd-api-secret"
    assert request.headers["DD-APPLICATION-KEY"] == "dd-app-secret"
    assert result["value"] == 0.25
    assert result["source"] == "datadog"
    assert "error" not in result


def test_datadog_with_no_series_is_empty_not_zero():
    result = _datadog(lambda request: httpx.Response(200, json={"status": "ok", "series": []})).query("q")

    assert result["value"] is None
    assert "error" not in result


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"status": "error", "error": "bad query text from a third party"}),
        httpx.Response(403, json={"errors": ["Forbidden"]}),
        httpx.Response(503),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json={"status": "ok", "series": [{"pointlist": [[1, "x"]]}]}),
    ],
)
def test_datadog_failures_are_errors_with_no_value(response):
    result = _datadog(lambda request: response).query("q")

    assert result["value"] is None
    assert result["error"]
    assert "third party" not in result["error"]
    assert "dd-" not in json.dumps(result)


def test_datadog_outage_opens_the_breaker_but_a_rejected_query_does_not():
    calls = []

    def down(request):
        calls.append(request)
        raise httpx.ConnectError("refused", request=request)

    source = _datadog(down)
    first = source.query("q")
    second = source.query("q")

    assert len(calls) == 1
    assert "unavailable" in second["error"]
    assert first["value"] is None

    rejected = _datadog(lambda request: calls.append(request) or httpx.Response(400, json={}))
    rejected.query("q")
    rejected.query("q")
    assert len(calls) == 3


# ─── CloudWatch ─────────────────────────────────────────────────────────────


def test_cloudwatch_sends_a_signed_get_metric_data_and_reads_the_newest_value():
    seen = {}

    def handler(request):
        seen["request"] = request
        return httpx.Response(
            200,
            json={
                "MetricDataResults": [
                    {"Id": "q", "StatusCode": "Complete", "Timestamps": [3.0, 2.0], "Values": [7.5, 1.0]}
                ]
            },
        )

    result = _cloudwatch(handler).query('SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2")')

    request = seen["request"]
    body = json.loads(request.content)
    assert str(request.url) == "https://monitoring.eu-west-1.amazonaws.com/"
    assert request.headers["X-Amz-Target"] == "GraniteServiceVersion20100801.GetMetricData"
    assert request.headers["Content-Type"] == "application/x-amz-json-1.0"
    assert request.headers["X-Amz-Date"] == "20231114T221320Z"
    assert request.headers["Authorization"].startswith(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/eu-west-1/monitoring/aws4_request, "
        "SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
    )
    assert "aws-secret-key-value" not in str(request.headers)
    assert body["MetricDataQueries"][0]["Expression"] == 'SELECT AVG(CPUUtilization) FROM SCHEMA("AWS/EC2")'
    assert body["EndTime"] - body["StartTime"] == 900
    assert body["ScanBy"] == "TimestampDescending"
    assert result["value"] == 7.5
    assert result["source"] == "cloudwatch"


def test_cloudwatch_signs_the_session_token_when_one_is_set():
    seen = {}

    def handler(request):
        seen["request"] = request
        return httpx.Response(200, json={"MetricDataResults": []})

    result = _cloudwatch(handler, cloudwatch_session_token="session-token-value").query("q")

    assert seen["request"].headers["X-Amz-Security-Token"] == "session-token-value"
    assert "x-amz-security-token" in seen["request"].headers["Authorization"]
    assert result["value"] is None
    assert "error" not in result


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, json={"MetricDataResults": [{"StatusCode": "InternalError", "Values": []}]}),
        httpx.Response(200, json={"MetricDataResults": [{"StatusCode": "Forbidden", "Values": []}]}),
        httpx.Response(400, json={"__type": "ValidationError", "message": "bad expression"}),
        httpx.Response(403, json={"__type": "AccessDeniedException"}),
        httpx.Response(500),
        httpx.Response(200, content=b"<xml/>"),
    ],
)
def test_cloudwatch_failures_are_errors_with_no_value(response):
    result = _cloudwatch(lambda request: response).query("q")

    assert result["value"] is None
    assert result["error"]
    assert "aws-secret" not in json.dumps(result)


def test_cloudwatch_endpoint_can_be_overridden():
    seen = {}

    def handler(request):
        seen["host"] = request.url.host
        return httpx.Response(200, json={"MetricDataResults": []})

    _cloudwatch(handler, cloudwatch_url="https://vpce.monitoring.example.test").query("q")

    assert seen["host"] == "vpce.monitoring.example.test"


# ─── Telemetry and the engine ───────────────────────────────────────────────


def test_telemetry_routes_a_source_and_refuses_one_that_is_not_configured():
    def handler(request):
        return httpx.Response(200, json={"status": "ok", "series": [{"pointlist": [[1, 4.0]]}]})

    configured = Telemetry(Settings(**DATADOG), client=_client(handler))
    bare = Telemetry(Settings())
    try:
        assert query_source(configured, "datadog", "q")["value"] == 4.0
        missing = query_source(bare, "datadog", "q")
        assert missing["value"] is None
        assert "not configured" in missing["error"]
        assert bare.prometheus_query is not None
    finally:
        configured.close()
        bare.close()


def test_query_source_keeps_prometheus_reads_on_prometheus_query():
    class OnlyPrometheus:
        def prometheus_query(self, query):
            return {"query": query, "value": 1.0}

    assert query_source(OnlyPrometheus(), "prometheus", "up")["value"] == 1.0


CATALOG = """
    [[services]]
    name = "pay"
    liveness = "pay_down"

    [[signals]]
    name = "pay_errors"
    title = "Pay errors"
    severity = "high"
    service = "pay"
    cause = "service:pay"
    source = "datadog"
    query = "avg:pay.errors{*}"
    threshold = 0.05

    [[signals]]
    name = "pay_down"
    title = "Pay down"
    severity = "high"
    service = "pay"
    cause = "service:pay"
    source = "cloudwatch"
    query = 'SELECT MAX(Down) FROM SCHEMA("Pay")'
    threshold = 0.5

    [[causes]]
    key = "service:pay"
    hypothesis = "Pay is failing."
"""


class ScriptedTelemetry:
    """Answers by source, so the test shows which source each signal was read from."""

    def __init__(self):
        self.answers = {"datadog": {"value": 0.4}, "cloudwatch": {"value": 0.0}}
        self.reads = []

    def prometheus_query(self, query):
        raise AssertionError("a Datadog or CloudWatch signal must not be read from Prometheus")

    def external_query(self, source, query):
        self.reads.append((source, query))
        return self.answers[source]

    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=30):
        return []


def _engine(tmp_path, **overrides):
    path = tmp_path / "catalog.toml"
    path.write_text(textwrap.dedent(CATALOG))
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"),
        runbook_dir=str(tmp_path / "runbooks"),
        catalog_path=str(path),
        detection_cycles=1,
        **DATADOG,
        **CLOUDWATCH,
        **overrides,
    )
    store = Store(settings.db_path)
    telemetry = ScriptedTelemetry()
    engine = IncidentEngine(settings, store, telemetry)
    engine._spawn_investigation = lambda incident_id: None
    return engine, store, telemetry


def test_engine_reads_each_signal_from_its_source_and_records_it_as_evidence(tmp_path):
    engine, store, telemetry = _engine(tmp_path)

    engine.run_once()

    assert sorted(telemetry.reads) == [
        ("cloudwatch", 'SELECT MAX(Down) FROM SCHEMA("Pay")'),
        ("datadog", "avg:pay.errors{*}"),
    ]
    [incident] = store.list_incidents()
    assert incident["root_cause_key"] == "service:pay"
    assert incident["data"]["latest_evidence"]["source"] == "datadog"


def test_an_unreadable_source_is_never_read_as_healthy(tmp_path):
    engine, store, telemetry = _engine(tmp_path)
    telemetry.answers["datadog"] = {"value": None, "error": "HTTP error: ConnectError"}

    engine.run_once()

    assert engine.signal_states["pay_errors"] == "unavailable"
    assert not [i for i in store.list_incidents() if i["root_cause_key"] == "service:pay"]


def test_a_signal_needs_its_source_to_be_configured(tmp_path):
    path = tmp_path / "catalog.toml"
    path.write_text(textwrap.dedent(CATALOG))

    with pytest.raises(SettingsError) as exc:
        Settings(catalog_path=str(path), **DATADOG)
    assert "pay_down" in str(exc.value)
    assert "AEGIS_CLOUDWATCH" in str(exc.value)
    assert "pay_errors" not in str(exc.value)


def test_a_catalog_cannot_name_an_unknown_source(tmp_path):
    path = tmp_path / "catalog.toml"
    path.write_text(textwrap.dedent(CATALOG).replace('"datadog"', '"graphite"'))

    with pytest.raises(SettingsError, match="source"):
        Settings(catalog_path=str(path), **CLOUDWATCH)


def test_source_failures_are_logged_without_credentials(caplog):
    caplog.set_level(logging.DEBUG)
    source = _datadog(lambda request: httpx.Response(403, json={"errors": ["dd-api-secret"]}))

    source.query("q")

    assert "dd-api-secret" not in caplog.text
    assert "dd-app-secret" not in caplog.text


# ─── Settings ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("overrides", "variable"),
    [
        ({"datadog_api_key": "k"}, "AEGIS_DATADOG_APP_KEY"),
        ({"datadog_app_key": "k"}, "AEGIS_DATADOG_API_KEY"),
        ({**DATADOG, "datadog_url": "http://api.datadoghq.test"}, "AEGIS_DATADOG_URL"),
        ({**DATADOG, "datadog_api_key": "bad\nkey"}, "AEGIS_DATADOG_API_KEY"),
        ({"cloudwatch_region": "eu-west-1"}, "AEGIS_CLOUDWATCH_ACCESS_KEY_ID"),
        ({**CLOUDWATCH, "cloudwatch_region": "not a region"}, "AEGIS_CLOUDWATCH_REGION"),
        ({**CLOUDWATCH, "cloudwatch_url": "http://monitoring.example.test"}, "AEGIS_CLOUDWATCH_URL"),
        ({"cloudwatch_session_token": "t"}, "AEGIS_CLOUDWATCH_SESSION_TOKEN"),
    ],
)
def test_source_settings_name_the_variable_that_is_wrong(overrides, variable):
    with pytest.raises(SettingsError, match=variable):
        Settings(**overrides)


def test_sources_are_off_by_default_and_secrets_stay_out_of_repr():
    assert Settings().datadog_api_key == ""
    assert Settings().cloudwatch_access_key_id == ""
    text = repr(Settings(**DATADOG, **CLOUDWATCH, cloudwatch_session_token="session-token-value"))
    for secret in ("dd-api-secret", "dd-app-secret", "AKIDEXAMPLE", "aws-secret-key-value", "session-token-value"):
        assert secret not in text
