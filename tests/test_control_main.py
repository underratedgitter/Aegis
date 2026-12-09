"""The control plane trusts X-Forwarded-For only from the proxies AEGIS_FORWARDED_ALLOW_IPS names."""

import pytest
import uvicorn
from fastapi.testclient import TestClient

from aegis import control_main, control_plane
from aegis.auth import AuthFailureLimiter
from aegis.settings import Settings, SettingsError

PROXY = ("10.0.0.9", 40000)


@pytest.fixture(autouse=True)
def _locked_down(monkeypatch):
    monkeypatch.delenv("AEGIS_FORWARDED_ALLOW_IPS", raising=False)
    monkeypatch.setattr(control_plane, "API_KEY", "admin-key")
    monkeypatch.setattr(control_plane, "_auth_failures", AuthFailureLimiter(2, 60))


def _served(forwarded_allow_ips: str, peer: tuple[str, int]) -> TestClient:
    """The control plane wrapped exactly as uvicorn wraps it for these settings."""
    options = control_main.proxy_options(
        Settings(forwarded_allow_ips=forwarded_allow_ips)
    )
    config = uvicorn.Config("aegis.control_plane:app", log_config=None, **options)
    config.load()
    return TestClient(config.loaded_app, client=peer)


def _bad(client: TestClient, forwarded_for: str) -> int:
    return client.post(
        "/api/engine/run-once",
        headers={"Authorization": "Bearer wrong", "X-Forwarded-For": forwarded_for},
    ).status_code


def _good(client: TestClient, forwarded_for: str) -> int:
    return client.post(
        "/api/engine/run-once",
        headers={"Authorization": "Bearer admin-key", "X-Forwarded-For": forwarded_for},
    ).status_code


def test_behind_a_trusted_proxy_one_client_is_locked_out_alone():
    client = _served("10.0.0.0/8", PROXY)

    assert [_bad(client, "198.51.100.1") for _ in range(3)] == [401, 401, 429]
    assert _good(client, "198.51.100.2") == 200


def test_forwarded_for_from_an_untrusted_peer_is_ignored():
    client = _served("10.0.0.0/8", ("203.0.113.7", 40000))

    for _ in range(3):
        _bad(client, "198.51.100.1")

    # A spoofed header cannot dodge the lockout keyed on the real peer.
    assert _good(client, "198.51.100.2") == 429


def test_by_default_a_proxy_is_not_trusted():
    client = _served("", PROXY)

    for _ in range(3):
        _bad(client, "198.51.100.1")

    assert _good(client, "198.51.100.2") == 429


def test_main_passes_the_trusted_proxies_to_uvicorn(monkeypatch):
    calls = []
    monkeypatch.setattr(control_main.uvicorn, "run", lambda *a, **kw: calls.append(kw))
    monkeypatch.setenv("AEGIS_FORWARDED_ALLOW_IPS", "10.0.0.0/8, 192.168.1.4")

    control_main.main()

    [options] = calls
    assert options["proxy_headers"] is True
    assert options["forwarded_allow_ips"] == "10.0.0.0/8,192.168.1.4"


def test_main_keeps_uvicorns_default_when_unset(monkeypatch):
    calls = []
    monkeypatch.setattr(control_main.uvicorn, "run", lambda *a, **kw: calls.append(kw))

    control_main.main()

    [options] = calls
    assert "forwarded_allow_ips" not in options


@pytest.mark.parametrize("value", ["proxy.internal", "10.0.0.0/33", "10.0.0.1,", "*,10.0.0.1"])
def test_malformed_trusted_proxies_stop_startup(value):
    with pytest.raises(SettingsError, match="AEGIS_FORWARDED_ALLOW_IPS"):
        Settings(forwarded_allow_ips=value)


@pytest.mark.parametrize("value", ["*", "10.0.0.0/8", "127.0.0.1, ::1", "fd00::/8"])
def test_trusted_proxies_accept_addresses_networks_and_star(value):
    assert Settings(forwarded_allow_ips=value).forwarded_allow_ips == value
