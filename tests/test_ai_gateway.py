"""AI requests to a company's own OpenAI-format gateway, against a real local stand-in server.

The installed OpenAI library runs unmodified here: only the server is ours, on this computer, and
the key is made up. Nothing reaches a real AI service.
"""

import dataclasses
import ipaddress
import json
import logging
import ssl
import subprocess
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from aegis import control_main, control_plane
from aegis.agent import AgentInvestigator
from aegis.ai_providers import (
    OllamaProvider,
    OpenAIProvider,
    ai_destination,
    build_provider,
    check_ca_file,
)
from aegis.settings import PUBLIC_OPENAI_URL, Settings, SettingsError
from aegis.storage import Store

KEY = "corp-key-0123456789-made-up"
MESSAGES = [{"role": "user", "content": "hello"}]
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


def completion(content=None, tool_calls=None):
    message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = tool_calls
    body = {
        "id": "chatcmpl-1",
        "object": "chat.completion",
        "created": 1,
        "model": "corp-gpt",
        "choices": [{"index": 0, "finish_reason": "stop", "message": message}],
    }
    return 200, {"Content-Type": "application/json"}, json.dumps(body)


def tool_call(arguments="{}"):
    return {"id": "call-1", "type": "function", "function": {"name": "get_recent_logs", "arguments": arguments}}


class Gateway:
    """An HTTP(S) server with scripted replies; the last one repeats. A None reply never answers."""

    def __init__(self, *replies, tls=None):
        self.replies = list(replies)
        self.requests = []
        self.released = threading.Event()
        gateway = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                gateway.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body.decode()))
                reply = gateway.replies.pop(0) if len(gateway.replies) > 1 else gateway.replies[0]
                if reply is None:
                    gateway.released.wait(20)
                    return
                status, headers, text = reply
                self.send_response(status)
                for name, value in {**headers, "Content-Length": str(len(text.encode()))}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(text.encode())

            def do_GET(self):
                self.do_POST()

            def log_message(self, *args):
                pass

        class Server(ThreadingHTTPServer):
            daemon_threads = True

            def handle_error(self, request, client_address):
                """A refused certificate ends the handshake; that is what the test is about."""

        self.server = Server(("127.0.0.1", 0), Handler)
        if tls:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        self.url = f"{'https' if tls else 'http'}://127.0.0.1:{self.server.server_port}/v1"
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self):
        self.released.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def gateway():
    opened = []

    def start(*replies, tls=None):
        opened.append(Gateway(*replies, tls=tls))
        return opened[-1]

    yield start
    for server in opened:
        server.close()


@pytest.fixture(autouse=True)
def made_up_key(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", KEY)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)


def provider(url, *, timeout=5.0, ca_file=""):
    return OpenAIProvider("corp-gpt", timeout=timeout, max_retries=0, base_url=url, ca_file=ca_file)


class Authority:
    """A private certificate authority and a server certificate it signed."""

    def __init__(self, folder, name, host="127.0.0.1"):
        self.ca_file = folder / f"{name}-ca.crt"
        ca_key, ca_name = ec.generate_private_key(ec.SECP256R1()), self._name(f"{name} CA")
        ca = self._certificate(ca_name, ca_name, ca_key.public_key(), ca_key, ca_key, authority=True)
        self.ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = self._certificate(self._name(host), ca_name, key.public_key(), ca_key, ca_key, host=host)
        chain = folder / f"{name}.pem"
        chain.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            + leaf.public_bytes(serialization.Encoding.PEM)
        )
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(chain)

    @staticmethod
    def _name(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    @staticmethod
    def _certificate(subject, issuer, public_key, signer, issuer_key, *, authority=False, host=None):
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=authority, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=not authority,
                    key_cert_sign=authority,
                    crl_sign=authority,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        if host:
            try:
                name = x509.IPAddress(ipaddress.ip_address(host))
            except ValueError:
                name = x509.DNSName(host)
            builder = builder.add_extension(x509.SubjectAlternativeName([name]), critical=False)
        return builder.sign(signer, hashes.SHA256())


class Telemetry:
    def metric_snapshot(self):
        return []

    def recent_logs(self, service=None, limit=30):
        return [{"message": "dependency_failure for alice@example.com", "service": "checkout"}]

    def prometheus_query(self, query):
        return {"query": query, "value": 1.0}


@pytest.fixture
def investigate(tmp_path, caplog):
    """One investigation through the given address; returns the result and everything stored."""
    caplog.set_level(logging.DEBUG)

    def run(url, **overrides):
        settings = Settings(
            db_path=str(tmp_path / "db.sqlite"),
            log_dir=str(tmp_path / "logs"),
            runbook_dir="runbooks",
            openai_base_url=url,
            **overrides,
        )
        store = Store(settings.db_path)
        store.upsert_incident("inc-1", "t", "high", "dependency:inventory", {"value": 1})
        result = AgentInvestigator(settings, store, Telemetry()).investigate("inc-1")
        return result, json.dumps([store.get_incident("inc-1"), store.events("inc-1")], default=str)

    return run


# ─── Path, key and content ────────────────────────────────────────────────────


def test_an_investigation_uses_the_gateway_with_the_key_and_the_usual_redaction(gateway, investigate, caplog):
    server = gateway(completion(tool_calls=[tool_call()]), completion(json.dumps(ANSWER)))

    result, stored = investigate(server.url)

    assert result["mode"] == "llm_tool_calling"
    assert "fallback_reason" not in result
    assert [path for path, _, _ in server.requests] == ["/v1/chat/completions"] * 2
    assert {headers["authorization"] for _, headers, _ in server.requests} == {f"Bearer {KEY}"}
    last_body = server.requests[-1][2]
    assert "[redacted:email]" in last_body
    assert "alice@example.com" not in last_body
    assert KEY not in caplog.text + stored


def test_a_trailing_slash_in_the_address_does_not_change_the_path(gateway):
    server = gateway(completion("hi"))

    assert provider(f"{server.url}/").complete(MESSAGES, [], 5.0).content == "hi"
    assert server.requests[0][0] == "/v1/chat/completions"


def test_the_address_the_library_reads_by_itself_is_the_validated_setting(gateway, monkeypatch):
    server = gateway(completion("hi"))
    monkeypatch.setenv("OPENAI_BASE_URL", server.url)

    settings = Settings()
    build_provider(settings, timeout=5.0, max_retries=0).complete(MESSAGES, [], 5.0)

    assert settings.openai_address == server.url
    assert len(server.requests) == 1


def test_a_provider_ignores_an_address_that_only_the_library_sees(gateway, monkeypatch):
    configured, surprise = gateway(completion("hi")), gateway(completion("hi"))
    monkeypatch.setenv("OPENAI_BASE_URL", surprise.url)

    provider(configured.url).complete(MESSAGES, [], 5.0)

    assert len(configured.requests) == 1
    assert surprise.requests == []


@pytest.mark.parametrize("make", [provider, lambda url: OllamaProvider(url.removesuffix("/v1"), "llama3.1", timeout=5.0)])
def test_requests_to_this_computer_never_go_through_a_proxy(gateway, monkeypatch, make):
    server, proxy = gateway(completion("hi")), gateway(completion("from the proxy"))
    monkeypatch.setenv("HTTP_PROXY", proxy.url.removesuffix("/v1"))
    monkeypatch.setenv("ALL_PROXY", proxy.url.removesuffix("/v1"))

    assert make(server.url).complete(MESSAGES, [], 5.0).content == "hi"
    assert proxy.requests == []


# ─── Redirects ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_not_followed(gateway, investigate, caplog, status):
    other = gateway(completion(json.dumps(ANSWER)))
    server = gateway((status, {"Location": f"{other.url}/chat/completions"}, ""))

    result, stored = investigate(server.url)

    assert other.requests == []
    assert result["mode"] == "local_fallback"
    assert f"redirect (HTTP {status}), which is not followed" in result["fallback_reason"]
    assert KEY not in caplog.text + stored


# ─── Certificates ─────────────────────────────────────────────────────────────


def test_a_private_certificate_is_accepted_only_with_the_setting(gateway, investigate, tmp_path):
    corp = Authority(tmp_path, "corp")
    server = gateway(completion(json.dumps(ANSWER)), tls=corp.context)

    refused, _ = investigate(server.url)
    assert refused["mode"] == "local_fallback"
    assert "certificate of 127.0.0.1 was refused" in refused["fallback_reason"]
    assert "AEGIS_OPENAI_CA_FILE" in refused["fallback_reason"]
    assert server.requests == []

    accepted, _ = investigate(server.url, openai_ca_file=str(corp.ca_file))
    assert accepted["mode"] == "llm_tool_calling"


@pytest.mark.parametrize("problem", ["another authority", "another host"])
def test_the_setting_does_not_weaken_the_certificate_check(gateway, tmp_path, problem):
    corp = Authority(tmp_path, "corp", host="other.example.com" if problem == "another host" else "127.0.0.1")
    trusted = Authority(tmp_path, "unrelated") if problem == "another authority" else corp
    server = gateway(completion("hi"), tls=corp.context)

    with pytest.raises(RuntimeError, match="was refused"):
        provider(server.url, ca_file=str(trusted.ca_file)).complete(MESSAGES, [], 5.0)
    assert server.requests == []


@pytest.mark.parametrize(
    ("content", "message"),
    [(None, "cannot be read"), ("", "no readable PEM"), ("not a certificate", "no readable PEM")],
)
def test_an_unusable_certificate_file_stops_the_control_plane(tmp_path, monkeypatch, content, message):
    path = tmp_path / "ca.crt"
    if content is not None:
        path.write_text(content)
    monkeypatch.setenv("AEGIS_OPENAI_CA_FILE", str(path))
    monkeypatch.setattr(control_main.uvicorn, "run", lambda *a, **k: pytest.fail("the server started"))

    with pytest.raises(SystemExit, match=f"AEGIS_OPENAI_CA_FILE .*{message}"):
        control_main.main()

    monkeypatch.setattr(control_plane, "settings", Settings())
    with pytest.raises(SettingsError, match=message):
        control_plane._log_ai_destination()


def test_a_process_without_the_certificate_file_still_loads_the_shared_settings(tmp_path):
    """The Kubernetes backup job shares the ConfigMap but not the mounted certificate."""
    settings = Settings(openai_ca_file=str(tmp_path / "missing.crt"))

    check_ca_file(dataclasses.replace(settings, ai_provider="none"))
    with pytest.raises(SettingsError):
        check_ca_file(settings)


# ─── Failures: the built-in rules carry on, and the reason is visible ─────────

JSON = {"Content-Type": "application/json"}
NOT_CHAT = "ValueError: the AI service's answer is not an OpenAI chat completion"


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        ((401, JSON, json.dumps({"error": {"message": f"unknown key {KEY}"}})), "AuthenticationError (HTTP 401)"),
        ((400, {"Content-Type": "text/plain"}, f"bad header Bearer {KEY}"), "BadRequestError (HTTP 400)"),
        ((503, {**JSON, "x-should-retry": "false"}, "{}"), "InternalServerError (HTTP 503)"),
        ((200, {"Content-Type": "text/html"}, "<html>Sign in</html>"), NOT_CHAT),
        ((200, JSON, "<html>Sign in</html>"), NOT_CHAT),
        ((200, JSON, ""), NOT_CHAT),
        ((200, JSON, "null"), NOT_CHAT),
        ((200, JSON, "[1]"), NOT_CHAT),
        ((200, JSON, '{"output": [{"type": "message"}]}'), NOT_CHAT),
        ((200, JSON, '{"choices": []}'), NOT_CHAT),
        ((200, JSON, '{"choices": [{"message": {"content": [{"text": "hi"}]}}]}'), NOT_CHAT),
        (completion(tool_calls=[{**tool_call(), "function": {"name": "get_recent_logs", "arguments": {}}}]), NOT_CHAT),
        (completion(tool_calls=["get_recent_logs"]), NOT_CHAT),
    ],
)
def test_a_failing_gateway_falls_back_with_a_reason_and_without_the_key(gateway, investigate, caplog, reply, reason):
    result, stored = investigate(gateway(reply).url)

    assert result["mode"] == "local_fallback"
    assert result["recommendation"]["action"] == "clear_fault"
    assert result["fallback_reason"] == reason
    assert KEY not in caplog.text + stored


def test_a_silent_gateway_times_out_and_falls_back(gateway, investigate, caplog, monkeypatch):
    monkeypatch.setattr("aegis.agent.LLM_REQUEST_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr("aegis.agent.LLM_MAX_RETRIES", 0)

    result, stored = investigate(gateway(None).url)

    assert (result["mode"], result["fallback_reason"]) == ("local_fallback", "APITimeoutError")
    assert KEY not in caplog.text + stored


def test_an_unreachable_gateway_falls_back(gateway, investigate, monkeypatch):
    monkeypatch.setattr("aegis.agent.LLM_MAX_RETRIES", 0)
    server = gateway(completion("hi"))
    server.server.server_close()

    result, _ = investigate(server.url)

    assert (result["mode"], result["fallback_reason"]) == ("local_fallback", "APIConnectionError")


@pytest.mark.parametrize("bad", [f"{KEY}\n", f"{KEY}\u2019", f"{KEY} x"])
def test_a_key_that_cannot_be_sent_is_refused_without_repeating_it(gateway, investigate, caplog, monkeypatch, bad):
    monkeypatch.setenv("OPENAI_API_KEY", bad)
    server = gateway(completion("hi"))

    result, stored = investigate(server.url)

    assert "OPENAI_API_KEY contains" in result["fallback_reason"]
    assert server.requests == []
    assert KEY not in caplog.text + stored


# ─── The address setting ──────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "address",
    [
        "https://ai-gateway.example.com/v1",
        "https://ai-gateway.example.com:8443/openai/v1/",
        "http://localhost:4000/v1",
        "http://127.0.0.1:4000",
        "http://[::1]:4000/v1",
        "  https://ai-gateway.example.com/v1  ",
    ],
)
def test_usable_addresses_are_accepted(address):
    assert Settings(openai_base_url=address).openai_address == address.strip()


@pytest.mark.parametrize("blank", ["", "  "])
def test_a_blank_address_is_the_public_service(monkeypatch, blank):
    monkeypatch.setenv("OPENAI_BASE_URL", blank)

    assert Settings().openai_address == PUBLIC_OPENAI_URL


@pytest.mark.parametrize(
    ("address", "message"),
    [
        ("http://ai-gateway.example.com/v1", "must use https"),
        ("http://10.0.0.5/v1", "must use https"),
        ("http://localhost.example.com/v1", "must use https"),
        ("ai-gateway.example.com/v1", "must be an https URL"),
        ("https:///v1", "must be an https URL"),
        ("https://ai-gateway.example.com:port/v1", "must be a valid https URL"),
        ("https://user:hunter2@ai-gateway.example.com/v1", "must not contain a user name or password"),
        ("https://@ai-gateway.example.com/v1", "must not contain a user name or password"),
        ("https://ai-gateway.example.com/v1?key=hunter2", "must not contain a query"),
        ("https://ai-gateway.example.com/v1?", "must not contain a query"),
        ("https://ai-gateway.example.com/v1#", "must not contain a query or fragment"),
        ("https://ai-gateway.example.com/v1#hunter2", "without a fragment"),
        ("https://ai-gateway.example.com/v1\nhunter2", "without spaces, control characters"),
        ("https://ai-gateway.exam\u0440le.com/v1", "non-ASCII"),
        ("https://ai-gateway.example.com\\.other.example/v1", "plain host name"),
    ],
)
def test_an_unsafe_address_stops_startup_without_repeating_it(monkeypatch, address, message):
    monkeypatch.setenv("OPENAI_BASE_URL", address)

    with pytest.raises(SettingsError, match=f"OPENAI_BASE_URL .*{message}") as refused:
        Settings()
    assert "hunter2" not in str(refused.value)


@pytest.mark.parametrize("ai_provider", ["ollama", "none"])
def test_an_address_that_is_not_used_is_not_checked(ai_provider):
    assert Settings(ai_provider=ai_provider, openai_base_url="http://unused.example.com").ai_provider == ai_provider


# ─── Saying where AI requests go ──────────────────────────────────────────────


@pytest.mark.parametrize(
    ("overrides", "kind", "host", "message"),
    [
        ({}, "public", "api.openai.com", "the public OpenAI service"),
        ({"openai_base_url": "https://eu.api.openai.com/v1"}, "public", "eu.api.openai.com", "the public OpenAI"),
        ({"openai_base_url": "https://API.OpenAI.com./v1"}, "public", "api.openai.com", "the public OpenAI"),
        ({"openai_base_url": "https://api.openai.com.example.com"}, "custom", "api.openai.com.example.com", "gateway"),
        (
            {"openai_base_url": "https://ai-gateway.example.com:8443/team/v1"},
            "custom",
            "ai-gateway.example.com",
            "your company's gateway at ai-gateway.example.com.",
        ),
        ({"openai_base_url": "http://localhost:4000/v1"}, "this_computer", "localhost", "stay on this computer"),
        ({"ai_provider": "ollama"}, "this_computer", "localhost", "stay on this computer"),
        (
            {"ai_provider": "ollama", "ollama_url": "http://user:hunter2@ollama.example.com:11434"},
            "custom",
            "ollama.example.com",
            "the Ollama server at ollama.example.com",
        ),
        ({"ai_provider": "none"}, "none", None, "AEGIS_AI_PROVIDER is none"),
    ],
)
def test_the_destination_is_named_by_host_only(overrides, kind, host, message):
    destination = ai_destination(Settings(**overrides))

    assert (destination.kind, destination.host) == (kind, host)
    assert message in destination.message
    assert not any(part in destination.message for part in ("8443", "team", "hunter2", "11434", "4000"))


def test_without_a_key_nothing_is_sent_even_with_a_gateway_set(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY")

    destination = ai_destination(Settings(openai_base_url="https://ai-gateway.example.com/v1"))

    assert destination.kind == "none"
    assert "OPENAI_API_KEY is not set" in destination.message


def test_the_api_and_the_startup_log_say_where_requests_go(monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    monkeypatch.setattr(control_plane, "settings", Settings(openai_base_url="https://ai-gateway.example.com/v1"))

    control_plane._log_ai_destination()
    response = TestClient(control_plane.app).get("/api/ai")

    assert response.json() == {
        "kind": "custom",
        "host": "ai-gateway.example.com",
        "message": "AI requests go to your company's gateway at ai-gateway.example.com.",
    }
    assert response.json()["message"] in caplog.text
    assert KEY not in response.text + caplog.text


def test_the_destination_needs_the_api_key(monkeypatch):
    monkeypatch.setattr(control_plane, "API_KEY", "admin-key-for-this-test")

    assert TestClient(control_plane.app).get("/api/ai").status_code == 401


def test_the_real_start_command_refuses_an_unsafe_address(tmp_path):
    environment = {"AEGIS_HOST": "127.0.0.1", "OPENAI_BASE_URL": "http://ai-gateway.example.com/v1", "PATH": ""}

    run = subprocess.run(
        [sys.executable, "-m", "aegis.control_main"], env=environment, capture_output=True, text=True, timeout=60
    )

    assert run.returncode == 1
    assert "OPENAI_BASE_URL must use https" in run.stderr
    assert "Traceback" not in run.stderr
