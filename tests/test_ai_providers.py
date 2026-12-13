"""The investigator talks to a model through one small provider interface: OpenAI or a local Ollama.

Everything runs against fakes: httpx.MockTransport for Ollama, a stub for the OpenAI SDK. Nothing
here reaches a network, and the deterministic investigator stays the default.
"""

import json
from types import SimpleNamespace

import httpx
import pytest

from aegis.agent import LLM_MAX_RETRIES, LLM_REQUEST_TIMEOUT_SECONDS, AgentInvestigator
from aegis.ai_providers import (
    OllamaProvider,
    OpenAIProvider,
    ToolCall,
    Turn,
    build_provider,
    provider_name,
)
from aegis.settings import Settings, SettingsError
from aegis.storage import Store

ANSWER = {
    "hypothesis": "inventory is down",
    "confidence": "high",
    "evidence": [{"source": "prometheus", "label": "errors", "detail": "1.0"}],
    "recommendation": {
        "action": "clear_fault",
        "target": "inventory",
        "parameters": {"fault": "dependency"},
        "reason": "known fault",
    },
    "next_checks": [],
}


@pytest.fixture(autouse=True)
def no_openai_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)


class Telemetry:
    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=30):
        return [{"message": "dependency_failure", "service": "checkout"}]

    def prometheus_query(self, query):
        return {"query": query, "value": 1.0}


class FakeOllama:
    """An Ollama server speaking its OpenAI-compatible chat endpoint; replies are scripted."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        if isinstance(reply, httpx.Response):
            return reply
        return httpx.Response(200, json={"choices": [{"message": reply}]})

    def bodies(self):
        return [json.loads(r.content) for r in self.requests]


def tool_message(name="get_recent_logs", arguments='{}', call_id="call-1"):
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [{"id": call_id, "type": "function", "function": {"name": name, "arguments": arguments}}],
    }


def investigator(tmp_path, ollama, **overrides):
    settings = Settings(
        db_path=str(tmp_path / "db.sqlite"),
        log_dir=str(tmp_path / "logs"),
        runbook_dir="runbooks",
        ai_provider="ollama",
        ollama_url="http://ollama.test:11434",
        **overrides,
    )
    store = Store(settings.db_path)
    store.upsert_incident("inc-1", "t", "high", "dependency:inventory", {"value": 1})
    agent = AgentInvestigator(settings, store, Telemetry())
    transport = httpx.MockTransport(ollama.handle)
    real = OllamaProvider

    def build(settings, *, timeout, max_retries):
        return real(settings.ollama_url, settings.ollama_model, timeout=timeout, transport=transport)

    return agent, store, build


@pytest.fixture
def serve(monkeypatch):
    def install(build):
        monkeypatch.setattr("aegis.agent.build_provider", build)

    return install


# ─── Selection: the deterministic investigator is the default ─────────────────


def test_with_no_key_and_no_choice_no_model_is_used():
    assert Settings().ai_provider == "auto"
    assert provider_name(Settings()) is None


def test_ollama_is_never_chosen_implicitly(monkeypatch):
    assert provider_name(Settings(ai_provider="auto", ollama_url="http://ollama:11434")) is None

    monkeypatch.setenv("OPENAI_API_KEY", "k")
    assert provider_name(Settings()) == "openai"  # unchanged from before providers existed


@pytest.mark.parametrize(
    ("choice", "key", "expected"),
    [
        ("auto", "", None),
        ("auto", "k", "openai"),
        ("openai", "", None),
        ("openai", "k", "openai"),
        ("ollama", "", "ollama"),
        ("ollama", "k", "ollama"),
        ("none", "k", None),
    ],
)
def test_the_provider_follows_the_setting_and_the_key(monkeypatch, choice, key, expected):
    monkeypatch.setenv("OPENAI_API_KEY", key)

    assert provider_name(Settings(ai_provider=choice)) == expected


def test_building_without_a_provider_is_an_error_the_investigator_falls_back_from():
    with pytest.raises(RuntimeError, match="No AI provider"):
        build_provider(Settings(ai_provider="none"), timeout=1.0, max_retries=0)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"ai_provider": "gemini"}, "AEGIS_AI_PROVIDER must be one of auto, openai, ollama, none, got 'gemini'"),
        ({"ai_provider": "ollama", "ollama_url": "ftp://x"}, r"AEGIS_OLLAMA_URL must be an http\(s\) URL"),
        ({"ai_provider": "ollama", "ollama_url": "ollama:11434"}, "AEGIS_OLLAMA_URL"),
        ({"ai_provider": "ollama", "ollama_model": " "}, "AEGIS_OLLAMA_MODEL must name a model"),
    ],
)
def test_a_misconfigured_provider_stops_startup(overrides, message):
    with pytest.raises(SettingsError, match=message):
        Settings(**overrides)


def test_the_ollama_settings_are_only_checked_when_it_is_selected():
    assert Settings(ollama_url="not a url").ai_provider == "auto"


# ─── The Ollama provider ──────────────────────────────────────────────────────


def provider(ollama):
    return OllamaProvider("http://ollama.test:11434/", "llama3.1", timeout=7.0, transport=httpx.MockTransport(ollama.handle))


def test_ollama_receives_the_chat_and_the_tools_and_nothing_else():
    ollama = FakeOllama({"role": "assistant", "content": "{}"})
    messages = [{"role": "user", "content": "hi"}]
    tools = [{"type": "function", "function": {"name": "get_recent_logs"}}]

    turn = provider(ollama).complete(messages, tools, 5.0)

    [request] = ollama.requests
    assert (request.method, str(request.url)) == ("POST", "http://ollama.test:11434/v1/chat/completions")
    assert "authorization" not in request.headers
    assert ollama.bodies() == [{"model": "llama3.1", "messages": messages, "tools": tools, "stream": False}]
    assert turn == Turn(content="{}", tool_calls=())


def test_ollama_tool_calls_become_tool_calls_with_json_text_arguments():
    ollama = FakeOllama(
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": "call_a", "type": "function", "function": {"name": "get_current_metrics", "arguments": '{"metric": "x"}'}},
                {"function": {"name": "get_recent_logs", "arguments": {"limit": 3}}},  # no id, arguments as an object
            ],
        }
    )

    turn = provider(ollama).complete([], [], 5.0)

    assert turn.tool_calls == (
        ToolCall("call_a", "get_current_metrics", '{"metric": "x"}'),
        ToolCall("call-1", "get_recent_logs", '{"limit": 3}'),
    )


@pytest.mark.parametrize("failure", [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), httpx.Response(500, text="boom")])
def test_an_unreachable_or_failing_server_raises(failure):
    ollama = FakeOllama(failure)

    with pytest.raises(httpx.HTTPError):
        provider(ollama).complete([], [], 5.0)


def test_a_reply_that_is_not_a_chat_completion_raises():
    ollama = FakeOllama(httpx.Response(200, json={"error": "model not found"}))

    with pytest.raises((KeyError, IndexError)):
        provider(ollama).complete([], [], 5.0)


def test_openai_is_built_with_the_bounded_timeout_and_retries(monkeypatch):
    seen = {}

    class FakeOpenAI:
        def __init__(self, **kwargs):
            seen.update(kwargs)
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

        def create(self, **kwargs):
            seen["request"] = kwargs
            call = SimpleNamespace(id="c1", function=SimpleNamespace(name="get_recent_logs", arguments="{}"))
            return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=None, tool_calls=[call]))])

    monkeypatch.setattr("openai.OpenAI", FakeOpenAI)

    turn = OpenAIProvider("gpt-test", timeout=4.0, max_retries=1).complete([{"role": "user", "content": "x"}], [], 3.0)

    assert (seen["timeout"], seen["max_retries"]) == (4.0, 1)
    assert (seen["request"]["model"], seen["request"]["tool_choice"], seen["request"]["timeout"]) == ("gpt-test", "auto", 3.0)
    assert turn == Turn(content=None, tool_calls=(ToolCall("c1", "get_recent_logs", "{}"),))


# ─── The investigator with Ollama behind it ───────────────────────────────────


def test_a_local_model_investigates_with_tools_and_proposes_a_validated_fix(tmp_path, serve):
    ollama = FakeOllama(tool_message(), {"role": "assistant", "content": json.dumps(ANSWER)})
    agent, store, build = investigator(tmp_path, ollama)
    serve(build)

    result = agent.investigate("inc-1")

    assert result["mode"] == "llm_tool_calling"
    assert result["recommendation"]["action"] == "clear_fault"
    first, second = ollama.bodies()
    assert [m["role"] for m in first["messages"]] == ["system", "user"]
    # The tool result went back to the model, tied to the id it asked with.
    assert [m["role"] for m in second["messages"]] == ["system", "user", "assistant", "tool"]
    assert second["messages"][3]["tool_call_id"] == "call-1"
    assert "dependency_failure" in second["messages"][3]["content"]
    assert store.get_incident("inc-1")["status"] == "recommendation_pending"


def test_what_the_local_model_receives_is_redacted_like_what_openai_receives(tmp_path, serve):
    ollama = FakeOllama({"role": "assistant", "content": json.dumps(ANSWER)})
    agent, store, build = investigator(tmp_path, ollama)
    store.upsert_incident("inc-1", "page ops@example.com", "high", "dependency:inventory", {"value": 1})
    serve(build)

    agent.investigate("inc-1")

    assert "ops@example.com" not in json.dumps(ollama.bodies())


def test_a_model_that_proposes_something_off_the_allowlist_is_rejected(tmp_path, serve):
    bad = {**ANSWER, "recommendation": {"action": "clear_fault", "target": "payments", "parameters": {}, "reason": "r"}}
    ollama = FakeOllama({"role": "assistant", "content": json.dumps(bad)})
    agent, _, build = investigator(tmp_path, ollama)
    serve(build)

    result = agent.investigate("inc-1")

    assert result["mode"] == "local_fallback"
    assert result["recommendation"]["target"] == "inventory"  # the deterministic fix instead


def test_an_unreachable_ollama_falls_back_to_the_deterministic_investigator(tmp_path, serve):
    ollama = FakeOllama(httpx.ConnectError("refused http://ollama.test:11434"))
    agent, store, build = investigator(tmp_path, ollama)
    serve(build)

    result = agent.investigate("inc-1")

    assert result["mode"] == "local_fallback"
    assert result["recommendation"] is not None
    assert result["fallback_reason"] == "ConnectError"  # class only: no host, no library text
    assert store.get_incident("inc-1")["status"] == "recommendation_pending"


def test_endless_tool_calls_from_a_local_model_stop_at_the_round_limit(tmp_path, serve):
    from aegis import agent as agent_module

    ollama = FakeOllama(tool_message())
    agent, _, build = investigator(tmp_path, ollama)
    serve(build)

    result = agent.investigate("inc-1")

    assert len(ollama.requests) == agent_module.LLM_MAX_TOOL_ROUNDS
    assert result["mode"] == "local_fallback"
    assert "tool-call budget" in result["fallback_reason"]


def test_the_circuit_breaker_stops_asking_a_dead_server(tmp_path, serve):
    ollama = FakeOllama(httpx.ConnectError("refused"))
    agent, _, build = investigator(tmp_path, ollama)
    serve(build)

    for _ in range(5):
        agent.investigate("inc-1")

    assert len(ollama.requests) == 3  # then the breaker is open


def test_the_model_cannot_call_a_tool_outside_the_read_only_set(tmp_path, serve):
    ollama = FakeOllama(
        tool_message(name="execute_remediation", arguments='{"target": "inventory"}'),
        {"role": "assistant", "content": json.dumps(ANSWER)},
    )
    agent, store, build = investigator(tmp_path, ollama)
    serve(build)

    agent.investigate("inc-1")

    tool_reply = ollama.bodies()[1]["messages"][-1]
    assert "Unknown tool" in tool_reply["content"]
    assert store.executions("inc-1") == []


def test_the_provider_is_not_even_built_when_none_is_configured(tmp_path, monkeypatch):
    settings = Settings(db_path=str(tmp_path / "db.sqlite"), log_dir=str(tmp_path / "logs"), runbook_dir="runbooks")
    store = Store(settings.db_path)
    store.upsert_incident("inc-1", "t", "high", "dependency:inventory", {"value": 1})
    monkeypatch.setattr("aegis.agent.build_provider", lambda *a, **k: pytest.fail("a provider was built"))

    result = AgentInvestigator(settings, store, Telemetry()).investigate("inc-1")

    assert result["mode"] == "local_fallback"
    assert "fallback_reason" not in result


def test_the_agent_passes_its_bounds_to_the_provider(tmp_path, serve):
    seen = {}
    ollama = FakeOllama({"role": "assistant", "content": json.dumps(ANSWER)})
    agent, _, build = investigator(tmp_path, ollama)

    def spy(settings, *, timeout, max_retries):
        seen.update(timeout=timeout, max_retries=max_retries)
        return build(settings, timeout=timeout, max_retries=max_retries)

    serve(spy)
    agent.investigate("inc-1")

    assert seen == {"timeout": LLM_REQUEST_TIMEOUT_SECONDS, "max_retries": LLM_MAX_RETRIES}
