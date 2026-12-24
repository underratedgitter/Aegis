"""The control plane trusts X-Forwarded-For only from the proxies AEGIS_FORWARDED_ALLOW_IPS names."""

import os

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
    monkeypatch.setenv("AEGIS_API_KEY", "admin-key")  # main() refuses an open API off loopback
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


class TestRefusesToServeAnOpenAPIBeyondLoopback:
    @pytest.fixture(autouse=True)
    def _served(self, monkeypatch):
        self.runs: list[dict] = []
        monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: self.runs.append(kwargs))
        monkeypatch.delenv("AEGIS_API_KEY", raising=False)
        monkeypatch.delenv("AEGIS_ALLOW_UNAUTHENTICATED", raising=False)

    @pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.0.2.10", "api.internal.example"])
    def test_a_reachable_host_without_a_key_is_refused_with_the_way_out(self, monkeypatch, host):
        monkeypatch.setenv("AEGIS_HOST", host)

        with pytest.raises(SystemExit) as refused:
            control_main.main()

        message = str(refused.value)
        assert host in message
        assert "AEGIS_API_KEY" in message
        assert "AEGIS_ALLOW_UNAUTHENTICATED" in message
        assert self.runs == []

    def test_the_default_host_is_not_loopback_so_a_bare_start_is_refused(self):
        with pytest.raises(SystemExit):
            control_main.main()

        assert self.runs == []

    @pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.5", "::1", "localhost"])
    def test_loopback_may_run_open_for_local_demos(self, monkeypatch, host):
        monkeypatch.setenv("AEGIS_HOST", host)

        control_main.main()

        assert self.runs[0]["host"] == host

    def test_a_key_allows_any_host(self, monkeypatch):
        monkeypatch.setenv("AEGIS_HOST", "0.0.0.0")
        monkeypatch.setenv("AEGIS_API_KEY", "a-long-random-key")

        control_main.main()

        assert self.runs[0]["host"] == "0.0.0.0"

    @pytest.mark.parametrize("value", ["1", "true"])
    def test_an_explicit_opt_out_allows_an_open_api_on_any_host(self, monkeypatch, value):
        monkeypatch.setenv("AEGIS_HOST", "0.0.0.0")
        monkeypatch.setenv("AEGIS_ALLOW_UNAUTHENTICATED", value)

        control_main.main()

        assert self.runs[0]["host"] == "0.0.0.0"

    def test_an_unrecognised_opt_out_value_is_not_treated_as_consent(self, monkeypatch):
        monkeypatch.setenv("AEGIS_HOST", "0.0.0.0")
        monkeypatch.setenv("AEGIS_ALLOW_UNAUTHENTICATED", "maybe")

        with pytest.raises(SystemExit) as refused:
            control_main.main()

        assert "AEGIS_ALLOW_UNAUTHENTICATED" in str(refused.value)
        assert self.runs == []


not_root = pytest.mark.skipif(os.getuid() == 0, reason="root can write everywhere")


class TestStorageItCannotWrite:
    """Kubernetes storage that ignores fsGroup hands over a volume only root can write."""

    @pytest.fixture(autouse=True)
    def _served(self, monkeypatch, tmp_path):
        self.runs: list[dict] = []
        monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: self.runs.append(kwargs))
        self.data = tmp_path / "data"
        self.data.mkdir()
        monkeypatch.setenv("AEGIS_DB_PATH", str(self.data / "aegis.db"))
        yield
        self.data.chmod(0o755)

    @not_root
    def test_an_unwritable_volume_is_refused_with_the_way_out(self):
        self.data.chmod(0o555)

        with pytest.raises(SystemExit) as refused:
            control_main.main()

        message = str(refused.value)
        assert f"{self.data} is not writable by uid {os.getuid()}" in message
        assert "mode 0555" in message
        assert "persistence.fixOwnership=true" in message
        assert "deploy/k8s/fix-ownership" in message
        assert self.runs == []

    @not_root
    @pytest.mark.parametrize("name", ["aegis.db", "aegis.db-wal", "aegis.db-shm"])
    def test_an_unwritable_database_file_is_named(self, name):
        (self.data / name).touch(0o444)

        with pytest.raises(SystemExit, match=f"{name} is not writable"):
            control_main.main()

    @not_root
    def test_postgresql_does_not_need_the_volume(self, monkeypatch):
        self.data.chmod(0o555)
        monkeypatch.setenv("AEGIS_DATABASE_URL", "postgresql://aegis@db.example/aegis")

        control_main.main()

        assert len(self.runs) == 1

    def test_a_directory_that_does_not_exist_yet_is_fine(self, monkeypatch):
        monkeypatch.setenv("AEGIS_DB_PATH", str(self.data / "new/deeper/aegis.db"))

        control_main.main()

        assert len(self.runs) == 1


class TestMissingServiceKey:
    CATALOG = """
[[services]]
name = "api"
liveness = "api_up"
{admin_url}

[[causes]]
key = "api_failing"
hypothesis = "API failing"

[[signals]]
name = "api_up"
title = "API down"
service = "api"
query = "up"
threshold = 1.0
direction = "lt"
severity = "high"
cause = "api_failing"
"""

    @pytest.fixture(autouse=True)
    def _served(self, monkeypatch):
        self.runs: list[dict] = []
        monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: self.runs.append(kwargs))

    def _start(self, monkeypatch, tmp_path, admin_url: str) -> None:
        path = tmp_path / "catalog.toml"
        path.write_text(self.CATALOG.format(admin_url=admin_url))
        monkeypatch.setenv("AEGIS_CATALOG_PATH", str(path))
        control_main.main()

    def test_a_catalog_that_needs_the_key_warns_and_still_starts(self, monkeypatch, tmp_path, capsys):
        self._start(monkeypatch, tmp_path, 'admin_url = "http://api.example"')

        warning = capsys.readouterr().err
        assert "AEGIS_SERVICE_KEY is not set" in warning
        assert "admin_url for api" in warning
        assert len(self.runs) == 1

    def test_no_warning_when_the_key_is_set(self, monkeypatch, tmp_path, capsys):
        monkeypatch.setenv("AEGIS_SERVICE_KEY", "service-key")

        self._start(monkeypatch, tmp_path, 'admin_url = "http://api.example"')

        assert capsys.readouterr().err == ""

    def test_no_warning_when_no_service_uses_it(self, monkeypatch, tmp_path, capsys):
        self._start(monkeypatch, tmp_path, "")

        assert capsys.readouterr().err == ""

    def test_no_warning_for_the_bundled_demo(self, capsys):
        control_main.main()

        assert capsys.readouterr().err == ""
