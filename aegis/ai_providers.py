"""Chat providers for the tool-calling investigator: OpenAI, or a local Ollama server.

The investigator speaks one small interface. A provider turns the chat messages and tool
schemas into one model turn: either text, or tool calls for Aegis to run. Everything around the
model (the redaction, the tool allowlist, the time and size budgets, the circuit breaker, the
validation of the proposed fix and the fall back to the deterministic investigator) lives in the
investigator, so a provider cannot widen what the model may do.

AEGIS_AI_PROVIDER picks one: "auto" (the default) uses OpenAI only while OPENAI_API_KEY is set,
"openai" the same, "ollama" a local server at AEGIS_OLLAMA_URL, and "none" never calls a model.
Ollama is never chosen implicitly.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

import httpx

if TYPE_CHECKING:
    from aegis.settings import Settings

OLLAMA_CONNECT_TIMEOUT_SECONDS = 3.0


@dataclass(frozen=True)
class ToolCall:
    """One tool the model asked for; `arguments` is the JSON text the model wrote."""

    id: str
    name: str
    arguments: str


@dataclass(frozen=True)
class Turn:
    """What the model said: its text, and the tools it wants run before it continues."""

    content: str | None
    tool_calls: tuple[ToolCall, ...] = ()


class ChatProvider(Protocol):
    """A model Aegis can hold a tool-calling conversation with."""

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], timeout: float) -> Turn:
        """One model turn; raises on any failure, and the caller falls back to the local investigator."""
        ...


class OpenAIProvider:
    """OpenAI's chat completions API, with the key read from OPENAI_API_KEY by the SDK."""

    def __init__(self, model: str, *, timeout: float, max_retries: int):
        from openai import OpenAI

        self.model = model
        # The SDK default is a 10 minute timeout with 2 retries, which would pin the
        # investigation (and the incident in "investigating") through an outage.
        self._client = OpenAI(timeout=timeout, max_retries=max_retries)

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], timeout: float) -> Turn:
        # The messages and tools are plain dicts; the SDK accepts them at runtime but its
        # overloads require its typed param classes.
        response = self._client.chat.completions.create(  # type: ignore[call-overload]
            model=self.model, messages=messages, tools=tools, tool_choice="auto", timeout=timeout
        )
        message = response.choices[0].message
        calls = tuple(
            ToolCall(id=call.id, name=call.function.name, arguments=call.function.arguments)
            for call in message.tool_calls or []
        )
        return Turn(content=message.content, tool_calls=calls)


class OllamaProvider:
    """A local Ollama server, through its OpenAI-compatible chat endpoint.

    Nothing leaves the host Aegis is pointed at, and no key is involved. The model must support
    tool calling (for example llama3.1 or qwen2.5); one that does not simply answers in text.
    """

    def __init__(self, base_url: str, model: str, *, timeout: float, transport: httpx.BaseTransport | None = None):
        self.model = model
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=httpx.Timeout(timeout, connect=OLLAMA_CONNECT_TIMEOUT_SECONDS),
            transport=transport,
        )

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], timeout: float) -> Turn:
        response = self._client.post(
            "/v1/chat/completions",
            json={"model": self.model, "messages": messages, "tools": tools, "stream": False},
            timeout=timeout,
        )
        response.raise_for_status()
        data = response.json()
        message = data["choices"][0]["message"]
        calls = []
        for index, call in enumerate(message.get("tool_calls") or []):
            arguments = call["function"].get("arguments", "{}")
            calls.append(
                ToolCall(
                    id=str(call.get("id") or f"call-{index}"),
                    name=call["function"]["name"],
                    arguments=arguments if isinstance(arguments, str) else json.dumps(arguments),
                )
            )
        return Turn(content=message.get("content"), tool_calls=tuple(calls))


def provider_name(settings: Settings) -> str | None:
    """Which provider will answer, or None when the deterministic investigator does."""
    if settings.ai_provider == "ollama":
        return "ollama"
    if settings.ai_provider in ("auto", "openai") and os.getenv("OPENAI_API_KEY"):
        return "openai"
    return None


def build_provider(settings: Settings, *, timeout: float, max_retries: int) -> ChatProvider:
    """The configured provider; raises when none is, which the investigator treats as a failure.

    `timeout` bounds each request; `max_retries` is the OpenAI SDK's own retry count (Ollama is
    not retried: the investigator's circuit breaker already stops asking a server that is down).
    """
    name = provider_name(settings)
    if name == "ollama":
        return OllamaProvider(settings.ollama_url, settings.ollama_model, timeout=timeout)
    if name == "openai":
        return OpenAIProvider(settings.openai_model, timeout=timeout, max_retries=max_retries)
    raise RuntimeError("No AI provider is configured")
