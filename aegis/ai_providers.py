"""Chat providers for the tool-calling investigator: OpenAI, or a local Ollama server.

The investigator speaks one small interface. A provider turns the chat messages and tool
schemas into one model turn: either text, or tool calls for Aegis to run. Everything around the
model (the redaction, the tool allowlist, the time and size budgets, the circuit breaker, the
validation of the proposed fix and the fall back to the deterministic investigator) lives in the
investigator, so a provider cannot widen what the model may do.

AEGIS_AI_PROVIDER picks one: "auto" (the default) uses OpenAI only while OPENAI_API_KEY is set,
"openai" the same, "ollama" a local server at AEGIS_OLLAMA_URL, and "none" never calls a model.
Ollama is never chosen implicitly. OPENAI_BASE_URL sends the OpenAI requests to a company's own
OpenAI-format gateway instead; `ai_destination` says in plain words where requests go.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import weakref
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, Protocol
from urllib.parse import urlsplit

import httpx

from aegis.settings import LOOPBACK_HOSTS, PUBLIC_OPENAI_URL, SettingsError

if TYPE_CHECKING:
    from aegis.settings import Settings

OLLAMA_CONNECT_TIMEOUT_SECONDS = 3.0
PUBLIC_OPENAI_HOST = "api.openai.com"
NOT_A_CHAT_COMPLETION = "the AI service's answer is not an OpenAI chat completion"
_SENDABLE_KEY = re.compile(r"[!-~]*")
# Overrides HTTP_PROXY and friends: a request to this computer must not go through another one.
_NO_PROXY: dict[str, None] = {"http://": None, "https://": None}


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


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").rstrip(".")


def ca_context(path: str) -> ssl.SSLContext:
    """Certificate checks that trust only the authorities in this PEM file."""
    try:
        context = ssl.create_default_context(cafile=path)
    except ssl.SSLError:
        raise SettingsError(f"AEGIS_OPENAI_CA_FILE {path!r} holds no readable PEM certificate") from None
    except OSError as exc:
        raise SettingsError(f"AEGIS_OPENAI_CA_FILE {path!r} cannot be read: {exc.strerror}") from None
    if not context.cert_store_stats()["x509"]:
        raise SettingsError(f"AEGIS_OPENAI_CA_FILE {path!r} holds no certificate")
    return context


def check_ca_file(settings: Settings) -> None:
    """Refuse to start with an unusable AEGIS_OPENAI_CA_FILE; raises SettingsError."""
    if settings.ai_provider in ("auto", "openai") and settings.openai_ca_file.strip():
        ca_context(settings.openai_ca_file.strip())


def _certificate_failure(exc: BaseException) -> ssl.SSLCertVerificationError | None:
    """The failed certificate check behind a connection error, if that is what it was."""
    cause: BaseException | None = exc
    while cause is not None and not isinstance(cause, ssl.SSLCertVerificationError):
        cause = cause.__cause__ or cause.__context__
    return cause


def _openai_turn(response: Any) -> Turn:
    """The model's turn; raises ValueError for an answer in any other format."""
    try:
        message = response.choices[0].message
        content = message.content
        calls = tuple(
            ToolCall(id=call.id, name=call.function.name, arguments=call.function.arguments)
            for call in message.tool_calls or []
        )
    except (AttributeError, IndexError, KeyError, TypeError):
        raise ValueError(NOT_A_CHAT_COMPLETION) from None
    texts = [text for call in calls for text in (call.id, call.name, call.arguments)]
    if not all(isinstance(text, str) for text in [content or "", *texts]):
        raise ValueError(NOT_A_CHAT_COMPLETION)
    return Turn(content=content, tool_calls=calls)


class OpenAIProvider:
    """The OpenAI chat completions API, at the public service or a company's own gateway.

    The key (OPENAI_API_KEY) goes to `base_url` and nowhere else: redirects are not followed, and
    it is removed from error text, which a server may fill with whatever it was sent.
    """

    def __init__(
        self,
        model: str,
        *,
        timeout: float,
        max_retries: int,
        base_url: str = PUBLIC_OPENAI_URL,
        ca_file: str = "",
    ):
        from openai import DefaultHttpxClient, OpenAI

        self.model = model
        self._host = _host(base_url)
        self._key = os.getenv("OPENAI_API_KEY", "")
        if not _SENDABLE_KEY.fullmatch(self._key):
            # The HTTP library would quote the whole header, key included, in its error.
            raise RuntimeError("OPENAI_API_KEY contains a space, a line break or a non-ASCII character")
        http_client = DefaultHttpxClient(
            timeout=timeout,
            follow_redirects=False,
            verify=ca_context(ca_file) if ca_file else True,
            mounts=_NO_PROXY if self._host in LOOPBACK_HOSTS else None,
        )
        # The SDK closes only a client it made itself.
        weakref.finalize(self, http_client.close)
        # The SDK default is a 10 minute timeout with 2 retries, which would pin the
        # investigation (and the incident in "investigating") through an outage.
        self._client = OpenAI(base_url=base_url, timeout=timeout, max_retries=max_retries, http_client=http_client)

    def complete(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]], timeout: float) -> Turn:
        try:
            # The messages and tools are plain dicts; the SDK accepts them at runtime but its
            # overloads require its typed param classes.
            response = self._client.chat.completions.create(  # type: ignore[call-overload]
                model=self.model, messages=messages, tools=tools, tool_choice="auto", timeout=timeout
            )
        except json.JSONDecodeError:
            raise ValueError(NOT_A_CHAT_COMPLETION) from None
        except Exception as exc:
            if reason := self._plain_reason(exc):
                raise RuntimeError(reason) from None
            if self._key:
                exc.args = tuple(str(arg).replace(self._key, "[redacted:key]") for arg in exc.args)
            raise
        return _openai_turn(response)

    def _plain_reason(self, exc: Exception) -> str | None:
        """What went wrong, for the failures whose own message would not tell an operator."""
        if failure := _certificate_failure(exc):
            return (
                f"the certificate of {self._host} was refused ({failure.verify_message}); "
                "for a private certificate authority set AEGIS_OPENAI_CA_FILE"
            )
        status = getattr(exc, "status_code", None)
        if isinstance(status, int) and 300 <= status < 400:
            return f"{self._host} answered with a redirect (HTTP {status}), which is not followed; check OPENAI_BASE_URL"
        return None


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
            mounts=_NO_PROXY if _host(base_url) in LOOPBACK_HOSTS else None,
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


@dataclass(frozen=True)
class Destination:
    """Where AI requests go: "custom" is a server the operator chose, such as a company gateway."""

    kind: Literal["none", "this_computer", "public", "custom"]
    host: str | None
    message: str


def ai_destination(settings: Settings) -> Destination:
    """Where AI requests go right now, in plain words and with the host name only."""
    name = provider_name(settings)
    if name is None:
        why = "AEGIS_AI_PROVIDER is none" if settings.ai_provider == "none" else "OPENAI_API_KEY is not set"
        return Destination("none", None, f"AI requests go nowhere: {why}. The built-in rules investigate.")
    host = _host(settings.ollama_url if name == "ollama" else settings.openai_address)
    if host in LOOPBACK_HOSTS:
        return Destination("this_computer", host, f"AI requests stay on this computer ({host}).")
    if name == "ollama":
        return Destination("custom", host, f"AI requests go to the Ollama server at {host}.")
    if host == PUBLIC_OPENAI_HOST or host.endswith(f".{PUBLIC_OPENAI_HOST}"):
        return Destination("public", host, f"AI requests go to the public OpenAI service ({host}).")
    return Destination("custom", host, f"AI requests go to your company's gateway at {host}.")


def build_provider(settings: Settings, *, timeout: float, max_retries: int) -> ChatProvider:
    """The configured provider; raises when none is, which the investigator treats as a failure.

    `timeout` bounds each request; `max_retries` is the OpenAI SDK's own retry count (Ollama is
    not retried: the investigator's circuit breaker already stops asking a server that is down).
    """
    name = provider_name(settings)
    if name == "ollama":
        return OllamaProvider(settings.ollama_url, settings.ollama_model, timeout=timeout)
    if name == "openai":
        return OpenAIProvider(
            settings.openai_model,
            timeout=timeout,
            max_retries=max_retries,
            base_url=settings.openai_address,
            ca_file=settings.openai_ca_file.strip(),
        )
    raise RuntimeError("No AI provider is configured")
