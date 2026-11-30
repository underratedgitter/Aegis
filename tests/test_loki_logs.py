"""Logs of catalog services come from Loki; the demo keeps reading its local JSONL files."""

import json
import textwrap
from pathlib import Path

import httpx
import pytest

from aegis.settings import Settings, SettingsError
from aegis.telemetry import Telemetry

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "payments-catalog.toml"
NOW_NS = 1_764_496_000_000_000_000


def _settings(tmp_path, catalog_text=None):
    path = tmp_path / "catalog.toml"
    path.write_text(textwrap.dedent(catalog_text or EXAMPLE.read_text()))
    return Settings(
        db_path=str(tmp_path / "db.sqlite"),
        log_dir=str(tmp_path / "logs"),
        loki_url="http://loki:3100",
        catalog_path=str(path),
    )


def _loki_body(*values, stream=None):
    return {
        "status": "success",
        "data": {
            "resultType": "streams",
            "result": [{"stream": stream or {"job": "payments"}, "values": list(values)}],
        },
    }


class FakeLoki:
    """Stands in for the HTTP client: records each request and answers from a script."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls: list[tuple[str, dict]] = []

    def get(self, url, params=None, **_):
        self.calls.append((url, params or {}))
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(200, json=answer, request=httpx.Request("GET", url))

    def close(self):
        pass


@pytest.fixture
def telemetry(tmp_path, monkeypatch):
    instance = Telemetry(_settings(tmp_path))
    monkeypatch.setattr("aegis.telemetry.time.time_ns", lambda: NOW_NS)
    yield instance
    instance.close()


def test_example_catalog_reads_payments_logs_from_loki(telemetry, monkeypatch):
    loki = FakeLoki(
        _loki_body(
            [
                str(NOW_NS - 1_000_000_000),
                json.dumps({"level": "error", "message": "ledger timeout"}),
            ],
            [str(NOW_NS - 2_000_000_000), "plain text line"],
        )
    )
    monkeypatch.setattr(telemetry, "_client", loki)

    logs = telemetry.recent_logs("payments", 10)

    url, params = loki.calls[0]
    assert url == "http://loki:3100/loki/api/v1/query_range"
    assert params["query"] == '{job="payments"}'
    assert params["limit"] == "10"
    assert params["direction"] == "backward"
    assert int(params["end"]) == NOW_NS
    assert int(params["start"]) < NOW_NS
    assert [entry["message"] for entry in logs] == ["ledger timeout", "plain text line"]
    assert {entry["service"] for entry in logs} == {"payments"}
    assert logs[0]["level"] == "error"
    assert logs[0]["ts"].startswith("2025-11-30T")


def test_all_services_merges_every_loki_service_newest_first(telemetry, monkeypatch):
    loki = FakeLoki(
        _loki_body([str(NOW_NS - 3_000_000_000), "payments line"]),
        _loki_body([str(NOW_NS - 1_000_000_000), "ledger line"], stream={"job": "ledger"}),
    )
    monkeypatch.setattr(telemetry, "_client", loki)

    logs = telemetry.recent_logs(None, 10)

    assert [call[1]["query"] for call in loki.calls] == ['{job="payments"}', '{job="ledger"}']
    assert [(entry["service"], entry["message"]) for entry in logs] == [
        ("ledger", "ledger line"),
        ("payments", "payments line"),
    ]


def test_a_service_name_is_looked_up_never_sent_to_loki(telemetry, monkeypatch):
    loki = FakeLoki(_loki_body())
    monkeypatch.setattr(telemetry, "_client", loki)

    assert telemetry.recent_logs('payments"} or {job=~".+', 10) == []
    assert loki.calls == []


def test_loki_outage_returns_no_logs_and_fails_fast_afterwards(telemetry, monkeypatch):
    loki = FakeLoki(httpx.ConnectError("refused"))
    monkeypatch.setattr(telemetry, "_client", loki)

    assert telemetry.recent_logs("payments", 10) == []
    assert telemetry.recent_logs("payments", 10) == []
    assert len(loki.calls) == 1
    assert not telemetry.loki_breaker.allow()


def test_malformed_loki_answer_returns_no_logs(telemetry, monkeypatch):
    monkeypatch.setattr(
        telemetry, "_client", FakeLoki({"status": "success", "data": {"result": "nope"}})
    )
    assert telemetry.recent_logs("payments", 10) == []


def test_long_lines_are_clipped(telemetry, monkeypatch):
    monkeypatch.setattr(telemetry, "_client", FakeLoki(_loki_body([str(NOW_NS), "x" * 50_000])))
    [entry] = telemetry.recent_logs("payments", 10)
    assert len(entry["message"]) <= 4_100


def test_a_json_line_that_is_not_an_object_is_kept_as_text(telemetry, monkeypatch):
    monkeypatch.setattr(telemetry, "_client", FakeLoki(_loki_body([str(NOW_NS), "[1, 2]"])))
    [entry] = telemetry.recent_logs("payments", 10)
    assert entry["message"] == "[1, 2]"


def test_logs_selector_must_be_a_logql_stream_selector(tmp_path):
    text = EXAMPLE.read_text().replace("logs = '{job=\"payments\"}'", "logs = 'job=payments'")
    with pytest.raises(SettingsError, match="logs must be a LogQL stream selector"):
        _settings(tmp_path, text)


def test_demo_without_a_catalog_still_reads_local_files(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    line = {"ts": "2026-11-30T00:00:00", "service": "checkout", "message": "ok"}
    (logs / "checkout.jsonl").write_text(json.dumps(line) + "\n")
    telemetry = Telemetry(Settings(db_path=str(tmp_path / "db"), log_dir=str(logs)))
    try:
        assert [entry["message"] for entry in telemetry.recent_logs("checkout", 5)] == ["ok"]
    finally:
        telemetry.close()


def test_common_json_logger_fields_are_normalised(telemetry, monkeypatch):
    line = json.dumps({"level": "error", "ts": 1764496000.1, "msg": "ledger timeout"})
    monkeypatch.setattr(telemetry, "_client", FakeLoki(_loki_body([str(NOW_NS), line])))
    [entry] = telemetry.recent_logs("payments", 10)
    assert entry["message"] == "ledger timeout"
    assert entry["level"] == "error"
    # Loki's own timestamp wins, so every entry sorts and renders the same way.
    assert isinstance(entry["ts"], str) and entry["ts"].startswith("2025-11-30T")


class RoutedBackend:
    """Prometheus answers empty; Loki answers per selector."""

    def __init__(self, lines_by_selector):
        self.lines_by_selector = lines_by_selector
        self.log_queries: list[str] = []

    def get(self, url, params=None, **_):
        request = httpx.Request("GET", url)
        if url.endswith("/loki/api/v1/query_range"):
            self.log_queries.append(params["query"])
            values = [
                [str(NOW_NS - i * 1_000_000), line]
                for i, line in enumerate(self.lines_by_selector[params["query"]])
            ]
            return httpx.Response(200, json=_loki_body(*values), request=request)
        return httpx.Response(
            200, json={"status": "success", "data": {"result": []}}, request=request
        )

    def close(self):
        pass


def test_investigation_cites_the_incident_services_logs(tmp_path, monkeypatch):
    from aegis.agent import AgentInvestigator
    from aegis.storage import Store

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    settings = _settings(tmp_path)
    telemetry = Telemetry(settings)
    backend = RoutedBackend(
        {
            '{job="payments"}': ["payments card declined"],
            # A chatty neighbour whose newer lines must not crowd the incident's own out.
            '{job="ledger"}': [f"ledger noise {i}" for i in range(20)],
        }
    )
    monkeypatch.setattr(telemetry, "_client", backend)
    store = Store(settings.db_path)
    incident, _ = store.upsert_incident(
        "inc-pay-1",
        "Payments error rate is elevated",
        "high",
        "service:payments",
        {"rule": "payments_error_rate"},
    )
    try:
        result = AgentInvestigator(settings, store, telemetry).investigate(incident["id"])
    finally:
        telemetry.close()

    cited = [e["detail"] for e in result["evidence"] if e["source"] == "logs"]
    assert cited == ["payments card declined"]
    assert backend.log_queries == ['{job="payments"}']
