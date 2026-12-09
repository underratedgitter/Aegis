"""Text bound for an LLM is scrubbed of addresses, credentials and personal identifiers first."""

import json
from types import SimpleNamespace

import pytest

from aegis.agent import AgentInvestigator
from aegis.redact import redact_text
from aegis.settings import Settings
from aegis.storage import Store


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("login failed for alice.smith+ops@example.co.uk", "alice.smith+ops@example.co.uk"),
        ("peer 203.0.113.42 refused", "203.0.113.42"),
        ("upstream 10.1.2.3:8080 timed out", "10.1.2.3"),
        ("client 2001:db8::ff00:42:8329 connected", "2001:db8::ff00:42:8329"),
        ("client ::1 connected", "::1"),
        ("Authorization: Bearer abc.DEF-123_xyz~+/=", "abc.DEF-123_xyz~+/="),
        ("authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("key sk-proj-AbCdEf0123456789AbCdEf0123456789 leaked", "sk-proj-AbCdEf0123456789AbCdEf0123456789"),
        ("token ghp_0123456789abcdefghijklmnopqrstuvwxyz12 used", "ghp_0123456789abcdefghijklmnopqrstuvwxyz12"),
        ("aws AKIAIOSFODNN7EXAMPLE seen", "AKIAIOSFODNN7EXAMPLE"),
        ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJl end", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.c2lnbmF0dXJl"),
        ("connect password=hunter2hunter2 failed", "hunter2hunter2"),
        ("GET /x?api_key=s3cr3tvalue&x=1", "s3cr3tvalue"),
        ('{"secret": "topsecretvalue"}', "topsecretvalue"),
        ("digest 0123456789abcdef0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef0123456789abcdef"),
    ],
)
def test_sensitive_values_are_removed(text, secret):
    redacted = redact_text(text)

    assert secret not in redacted
    assert "[redacted" in redacted


@pytest.mark.parametrize(
    "text",
    [
        "2026-12-08T16:44:33.123456+00:00 request_completed",
        "at 10:42:17 the p95 reached 0.753s",
        "aegis 2.3.0 on python 3.14.1",
        "incident inc-3f9a1c2b04 root service:checkout error_rate=0.153",
        "dependency:inventory status=503 duration_ms=12.5 replicas=3",
        "token bucket exhausted for checkout",
        "sha 1a2b3c4 is deployed",
    ],
)
def test_ordinary_diagnostic_text_is_left_alone(text):
    assert redact_text(text) == text


def test_redaction_is_idempotent_and_keeps_json_parseable():
    payload = {"message": "user bob@example.com from 198.51.100.7 sent Bearer tok_abcdef123456", "n": 5}

    once = redact_text(json.dumps(payload))

    assert redact_text(once) == once
    assert json.loads(once)["n"] == 5


def _logs(message):
    return lambda service=None, limit=30: [{"message": message, "service": "checkout"}]


def test_everything_sent_to_the_model_is_redacted(tmp_path, monkeypatch):
    sent = []

    def create(**kwargs):
        sent.append(json.dumps(kwargs["messages"], default=str))
        if len(sent) == 1:
            call = SimpleNamespace(id="c1", function=SimpleNamespace(name="get_recent_logs", arguments="{}"))
            call.model_dump = lambda: {"id": "c1", "type": "function", "function": {"name": "get_recent_logs", "arguments": "{}"}}
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=[call]))])
        answer = {
            "hypothesis": "h",
            "confidence": "low",
            "evidence": [],
            "recommendation": {
                "action": "clear_fault",
                "target": "inventory",
                "parameters": {"fault": "dependency"},
                "reason": "known fault",
            },
            "next_checks": [],
        }
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(answer), tool_calls=None))])

    class FakeOpenAI:
        def __init__(self, **kwargs):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=create))

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr("openai.OpenAI", FakeOpenAI)
    settings = Settings(db_path=str(tmp_path / "db.sqlite"), log_dir=str(tmp_path / "logs"), runbook_dir="runbooks")
    store = Store(settings.db_path)
    store.upsert_incident(
        "inc-1", "Failures for carol@example.com", "high", "dependency:inventory",
        {"detail": "from 192.0.2.55 with Bearer incidenttoken123456"},
    )
    telemetry = SimpleNamespace(
        metric_snapshot=lambda: [],
        prometheus_query=lambda query: {"query": query, "value": 1.0},
        recent_logs=_logs("dave@example.com via 198.51.100.9 Authorization: Bearer logtoken987654321"),
    )

    AgentInvestigator(settings, store, telemetry).investigate("inc-1")

    assert len(sent) == 2
    for request in sent:
        for secret in ("carol@example.com", "192.0.2.55", "incidenttoken123456", "dave@example.com", "198.51.100.9", "logtoken987654321"):
            assert secret not in request
    assert "dependency:inventory" in sent[0]  # what the model needs is still there
    store.close()
