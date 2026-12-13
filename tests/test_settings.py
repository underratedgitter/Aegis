"""Tests for environment-driven settings resolution."""

import os

import pytest

from aegis.settings import Settings, SettingsError, parse_pause_windows


class TestEnvironmentResolution:
    def test_env_is_read_when_the_instance_is_built(self, monkeypatch):
        """Settings must not freeze environment values at import time."""
        monkeypatch.setenv("PROMETHEUS_URL", "http://prom.example:9090")
        assert Settings().prometheus_url == "http://prom.example:9090"

        monkeypatch.setenv("PROMETHEUS_URL", "http://prom-two.example:9090")
        assert Settings().prometheus_url == "http://prom-two.example:9090"

    def test_defaults_apply_when_unset(self, monkeypatch):
        monkeypatch.delenv("PROMETHEUS_URL", raising=False)
        assert Settings().prometheus_url == "http://localhost:9090"

    def test_explicit_arguments_win_over_env(self, monkeypatch):
        monkeypatch.setenv("AEGIS_DB_PATH", "/from/env.db")
        assert Settings(db_path="/explicit.db").db_path == "/explicit.db"

    def test_the_service_key_must_differ_from_the_admin_key(self):
        """A service that holds the admin key could act as an admin on the control plane."""
        with pytest.raises(SettingsError, match="AEGIS_SERVICE_KEY must differ from AEGIS_API_KEY"):
            Settings(api_key="same-key", service_key="same-key")
        # Header whitespace is stripped, so padding does not make a different credential.
        with pytest.raises(SettingsError, match="AEGIS_SERVICE_KEY must differ from AEGIS_API_KEY"):
            Settings(api_key="same-key", service_key=" same-key\n")

    def test_distinct_keys_are_accepted(self):
        settings = Settings(api_key="admin-key", service_key="service-key")
        assert settings.service_key == "service-key"
        assert "service-key" not in repr(settings)

    def test_integer_env_is_parsed(self, monkeypatch):
        monkeypatch.setenv("AEGIS_POLL_SECONDS", "17")
        assert Settings().poll_seconds == 17

    def test_blank_integer_uses_the_default(self, monkeypatch):
        monkeypatch.setenv("AEGIS_POLL_SECONDS", "  ")
        assert Settings().poll_seconds == 5

    def test_security_settings_are_exposed(self, monkeypatch):
        monkeypatch.setenv("AEGIS_API_KEY", "s3cret")
        monkeypatch.setenv("AEGIS_RATE_LIMIT_MAX", "5")
        settings = Settings()
        assert settings.api_key == "s3cret"
        assert settings.rate_limit_max == 5

    def test_api_key_defaults_to_empty(self, monkeypatch):
        monkeypatch.delenv("AEGIS_API_KEY", raising=False)
        assert Settings().api_key == ""

    def test_settings_are_frozen(self):
        settings = Settings()
        try:
            settings.prometheus_url = "http://nope"  # type: ignore[misc]
        except Exception as exc:
            assert "frozen" in str(exc).lower() or isinstance(exc, AttributeError)
        else:
            raise AssertionError("Settings should be immutable")

    def test_ensure_dirs_creates_paths(self, tmp_path):
        settings = Settings(
            db_path=str(tmp_path / "db" / "aegis.db"),
            log_dir=str(tmp_path / "logs"),
            runbook_dir=str(tmp_path / "runbooks"),
        )
        settings.ensure_dirs()
        assert (tmp_path / "db").is_dir()
        assert (tmp_path / "logs").is_dir()
        assert (tmp_path / "runbooks").is_dir()

    def test_os_environ_is_not_mutated(self, monkeypatch):
        monkeypatch.delenv("LOKI_URL", raising=False)
        Settings()
        assert "LOKI_URL" not in os.environ


class TestAllowedHosts:
    def test_defaults_cover_localhost_and_the_compose_services(self, monkeypatch):
        monkeypatch.delenv("AEGIS_ALLOWED_HOSTS", raising=False)
        assert set(Settings().allowed_hosts) == {"localhost", "127.0.0.1", "control", "checkout", "inventory"}

    def test_configured_hosts_extend_the_defaults(self, monkeypatch):
        monkeypatch.setenv("AEGIS_ALLOWED_HOSTS", "ops.example.com, *.internal.example")
        hosts = Settings().allowed_hosts
        assert {"ops.example.com", "*.internal.example", "localhost"} <= set(hosts)

    @pytest.mark.parametrize("entry", ["*", "https://ops.example.com", "ops.example.com:8000", "ops/example", "bad host", "-x"])
    def test_malformed_entries_name_the_variable(self, monkeypatch, entry):
        monkeypatch.setenv("AEGIS_ALLOWED_HOSTS", entry)
        with pytest.raises(SettingsError, match="AEGIS_ALLOWED_HOSTS entry"):
            Settings()


class TestFailFastValidation:
    @pytest.mark.parametrize(
        "name",
        [
            "AEGIS_POLL_SECONDS",
            "AEGIS_MAX_EVIDENCE",
            "AEGIS_RESOLUTION_CYCLES",
            "AEGIS_SIGNAL_EVENT_INTERVAL",
            "AEGIS_RATE_LIMIT_MAX",
            "AEGIS_RATE_LIMIT_WINDOW",
            "AEGIS_RATE_LIMIT_MUTATION_MAX",
            "AEGIS_AUTH_FAIL_MAX",
            "AEGIS_AUTH_FAIL_WINDOW",
            "AEGIS_MAX_BODY_BYTES",
            "PORT",
        ],
    )
    def test_malformed_integer_names_the_variable(self, monkeypatch, name):
        monkeypatch.setenv(name, "soon")
        with pytest.raises(SettingsError, match=f"{name} must be an integer, got 'soon'"):
            Settings()

    def test_signal_event_interval_defaults_to_a_minute_and_allows_zero(self, monkeypatch):
        monkeypatch.delenv("AEGIS_SIGNAL_EVENT_INTERVAL", raising=False)
        assert Settings().signal_event_interval == 60
        monkeypatch.setenv("AEGIS_SIGNAL_EVENT_INTERVAL", "0")
        assert Settings().signal_event_interval == 0

    def test_negative_signal_event_interval_is_rejected(self, monkeypatch):
        monkeypatch.setenv("AEGIS_SIGNAL_EVENT_INTERVAL", "-1")
        with pytest.raises(SettingsError, match="AEGIS_SIGNAL_EVENT_INTERVAL must be at least 0"):
            Settings()

    @pytest.mark.parametrize("value", ["0", "-5"])
    def test_non_positive_values_are_rejected(self, monkeypatch, value):
        monkeypatch.setenv("AEGIS_RATE_LIMIT_MAX", value)
        with pytest.raises(SettingsError, match="AEGIS_RATE_LIMIT_MAX must be at least 1"):
            Settings()

    @pytest.mark.parametrize("value", ["0", "65536", "-1"])
    def test_port_must_be_a_valid_tcp_port(self, monkeypatch, value):
        monkeypatch.setenv("PORT", value)
        with pytest.raises(SettingsError, match="PORT"):
            Settings()

    @pytest.mark.parametrize("value", ["65535", "1"])
    def test_port_bounds_are_inclusive(self, monkeypatch, value):
        monkeypatch.setenv("PORT", value)
        assert Settings().port == int(value)

    @pytest.mark.parametrize(
        "value", ["localhost:9090", "ftp://host", "http://", "http://host:notaport", "http://host:99999", ""]
    )
    def test_bad_urls_are_rejected(self, monkeypatch, value):
        monkeypatch.setenv("PROMETHEUS_URL", value)
        with pytest.raises(SettingsError, match="PROMETHEUS_URL"):
            Settings()

    def test_every_problem_is_reported_at_once(self, monkeypatch):
        monkeypatch.setenv("LOKI_URL", "nope")
        monkeypatch.setenv("PORT", "x")
        with pytest.raises(SettingsError) as exc:
            Settings()
        assert "LOKI_URL" in str(exc.value)
        assert "PORT" in str(exc.value)

    def test_explicit_arguments_are_validated_too(self):
        with pytest.raises(SettingsError, match="CHECKOUT_URL"):
            Settings(checkout_url="not a url")

    def test_compose_service_urls_are_accepted(self, monkeypatch):
        monkeypatch.setenv("PROMETHEUS_URL", "http://prometheus:9090")
        monkeypatch.setenv("LOKI_URL", "https://loki.internal.example:3100/")
        assert Settings().prometheus_url == "http://prometheus:9090"

    def test_missing_api_key_is_allowed_for_demo_mode(self, monkeypatch):
        monkeypatch.delenv("AEGIS_API_KEY", raising=False)
        assert Settings().api_key == ""


class TestWebhookSettings:
    def test_a_url_requires_a_long_enough_secret(self, monkeypatch):
        monkeypatch.setenv("AEGIS_WEBHOOK_URL", "https://hooks.example.test/aegis")
        monkeypatch.setenv("AEGIS_WEBHOOK_SECRET", "short")
        with pytest.raises(SettingsError, match="AEGIS_WEBHOOK_SECRET"):
            Settings()

    def test_a_malformed_url_is_rejected(self, monkeypatch):
        monkeypatch.setenv("AEGIS_WEBHOOK_URL", "ftp://hooks.example.test/aegis")
        monkeypatch.setenv("AEGIS_WEBHOOK_SECRET", "0123456789abcdef")
        with pytest.raises(SettingsError, match="AEGIS_WEBHOOK_URL"):
            Settings()

    def test_valid_webhook_settings_are_accepted(self, monkeypatch):
        monkeypatch.setenv("AEGIS_WEBHOOK_URL", "https://hooks.example.test/aegis")
        monkeypatch.setenv("AEGIS_WEBHOOK_SECRET", "0123456789abcdef")
        settings = Settings()
        assert settings.webhook_url.endswith("/aegis")
        assert settings.webhook_max_attempts == 3

    def test_too_many_attempts_are_rejected(self, monkeypatch):
        monkeypatch.setenv("AEGIS_WEBHOOK_MAX_ATTEMPTS", "6")
        with pytest.raises(SettingsError, match="AEGIS_WEBHOOK_MAX_ATTEMPTS must be at most 5"):
            Settings()


class TestSloSettings:
    def test_defaults(self, monkeypatch):
        for name in (
            "AEGIS_SLO_TARGET",
            "AEGIS_SLO_WINDOW",
            "AEGIS_SLO_BURN_THRESHOLD",
            "AEGIS_SLO_BURN_WINDOW",
        ):
            monkeypatch.delenv(name, raising=False)

        settings = Settings()

        assert settings.slo_target == 0.995
        assert settings.slo_window == "30m"
        assert settings.slo_burn_threshold == 6.0
        assert settings.slo_burn_window == "2m"

    def test_float_env_is_parsed(self, monkeypatch):
        monkeypatch.setenv("AEGIS_SLO_TARGET", "0.99")
        monkeypatch.setenv("AEGIS_SLO_BURN_THRESHOLD", "4.5")

        settings = Settings()

        assert settings.slo_target == 0.99
        assert settings.slo_burn_threshold == 4.5

    @pytest.mark.parametrize("value", ["0", "1", "-0.1", "1.1", "soon"])
    def test_invalid_target_is_rejected(self, monkeypatch, value):
        monkeypatch.setenv("AEGIS_SLO_TARGET", value)
        with pytest.raises(SettingsError, match="AEGIS_SLO_TARGET"):
            Settings()

    @pytest.mark.parametrize("value", ["0", "-1", "soon"])
    def test_invalid_threshold_is_rejected(self, monkeypatch, value):
        monkeypatch.setenv("AEGIS_SLO_BURN_THRESHOLD", value)
        with pytest.raises(SettingsError, match="AEGIS_SLO_BURN_THRESHOLD"):
            Settings()

    @pytest.mark.parametrize("name", ["AEGIS_SLO_WINDOW", "AEGIS_SLO_BURN_WINDOW"])
    @pytest.mark.parametrize("value", ["", "30", "2x", "0m", "1.5h"])
    def test_invalid_windows_are_rejected(self, monkeypatch, name, value):
        monkeypatch.setenv(name, value)
        with pytest.raises(SettingsError, match=name):
            Settings()

    def test_burn_window_cannot_exceed_the_slo_window(self, monkeypatch):
        monkeypatch.setenv("AEGIS_SLO_WINDOW", "5m")
        monkeypatch.setenv("AEGIS_SLO_BURN_WINDOW", "10m")
        with pytest.raises(SettingsError, match="AEGIS_SLO_BURN_WINDOW"):
            Settings()

    def test_equal_windows_are_allowed(self):
        settings = Settings(slo_window="5m", slo_burn_window="5m")
        assert settings.slo_burn_window == "5m"


class TestChatAdapterSettings:
    def test_adapters_are_optional(self):
        settings = Settings()
        assert settings.slack_webhook_url == ""
        assert settings.pagerduty_routing_key == ""
        assert settings.pagerduty_events_url == "https://events.pagerduty.com/v2/enqueue"

    def test_slack_url_is_validated_without_echoing_it(self):
        with pytest.raises(SettingsError, match="AEGIS_SLACK_WEBHOOK_URL") as exc:
            Settings(slack_webhook_url="ftp://hooks.slack.test/secret-path")
        assert "secret-path" not in str(exc.value)

    def test_valid_slack_url_is_accepted_without_the_generic_webhook_secret(self):
        settings = Settings(slack_webhook_url="https://hooks.slack.test/services/example")
        assert settings.slack_webhook_url.endswith("/example")

    def test_pagerduty_key_requires_a_valid_events_url(self):
        with pytest.raises(SettingsError, match="AEGIS_PAGERDUTY_EVENTS_URL"):
            Settings(
                pagerduty_routing_key="x" * 32,
                pagerduty_events_url="not-a-url",
            )

    def test_pagerduty_key_has_a_bounded_length(self):
        with pytest.raises(SettingsError, match="AEGIS_PAGERDUTY_ROUTING_KEY"):
            Settings(pagerduty_routing_key="x" * 256)


class TestNotificationPauseWindows:
    def test_empty_by_default(self):
        settings = Settings()
        assert settings.pause_windows_for("webhook") == ()
        assert settings.pause_windows_for("slack") == ()
        assert settings.pause_windows_for("pagerduty") == ()

    def test_daily_windows_are_parsed_per_destination_and_can_cross_midnight(self):
        settings = Settings(
            webhook_pause_windows="22:00-07:00",
            slack_pause_windows="12:00-12:30",
        )
        assert settings.pause_windows_for("webhook") == ((22 * 60, 7 * 60),)
        assert settings.pause_windows_for("slack") == ((12 * 60, 12 * 60 + 30),)
        assert settings.pause_windows_for("pagerduty") == ()

    def test_a_saved_window_list_parses_like_the_configured_one(self):
        assert parse_pause_windows("22:00-07:00, 12:00-12:30") == ((22 * 60, 7 * 60), (12 * 60, 12 * 60 + 30))
        assert parse_pause_windows("") == ()

    def test_windows_are_read_in_the_configured_timezone(self):
        assert Settings().notification_timezone == "UTC"
        assert str(Settings(notification_timezone="Europe/Berlin").notification_tz) == "Europe/Berlin"

    @pytest.mark.parametrize("value", ["", "Mars/Olympus", "Europe/Berl in", "../etc/passwd"])
    def test_unknown_timezones_name_the_variable(self, monkeypatch, value):
        monkeypatch.setenv("AEGIS_NOTIFICATION_TIMEZONE", value)
        with pytest.raises(SettingsError, match="AEGIS_NOTIFICATION_TIMEZONE"):
            Settings()

    @pytest.mark.parametrize(
        "name",
        [
            "AEGIS_WEBHOOK_PAUSE_WINDOWS",
            "AEGIS_SLACK_PAUSE_WINDOWS",
            "AEGIS_PAGERDUTY_PAUSE_WINDOWS",
            "AEGIS_OPSGENIE_PAUSE_WINDOWS",
            "AEGIS_TEAMS_PAUSE_WINDOWS",
            "AEGIS_EMAIL_PAUSE_WINDOWS",
        ],
    )
    @pytest.mark.parametrize(
        "value",
        ["24:00-07:00", "7:00-08:00", "22:00-22:00", "22:00", "22:00-07:00,"],
    )
    def test_malformed_windows_name_the_variable(self, monkeypatch, name, value):
        monkeypatch.setenv(name, value)
        with pytest.raises(SettingsError, match=name):
            Settings()


class TestCorsOrigins:
    def test_default_is_no_cross_origin_access(self, monkeypatch):
        monkeypatch.delenv("AEGIS_CORS_ORIGINS", raising=False)
        assert Settings().cors_origins == ()

    def test_comma_separated_origins_are_parsed_and_normalised(self, monkeypatch):
        monkeypatch.setenv("AEGIS_CORS_ORIGINS", " https://ops.example.com/ ,http://localhost:3000,, ")
        assert Settings().cors_origins == ("https://ops.example.com", "http://localhost:3000")

    @pytest.mark.parametrize(
        "value", ["*", "ops.example.com", "https://ops.example.com/app", "javascript:alert(1)", "https://h:bad"]
    )
    def test_unusable_origins_are_rejected(self, monkeypatch, value):
        monkeypatch.setenv("AEGIS_CORS_ORIGINS", value)
        with pytest.raises(SettingsError, match="AEGIS_CORS_ORIGINS"):
            Settings()


class TestEngineSupervisionSettings:
    DEFAULTS = (
        ("AEGIS_CYCLE_TIMEOUT_SECONDS", "cycle_timeout_seconds", 60),
        ("AEGIS_ENGINE_STALE_INTERVALS", "engine_stale_intervals", 3),
        ("AEGIS_ENGINE_MAX_BACKOFF_SECONDS", "engine_max_backoff_seconds", 60),
        ("AEGIS_SHUTDOWN_GRACE_SECONDS", "shutdown_grace_seconds", 10),
        ("AEGIS_LEADER_LEASE_SECONDS", "leader_lease_seconds", 30),
    )

    @pytest.mark.parametrize(("name", "attribute", "default"), DEFAULTS)
    def test_defaults_and_overrides(self, monkeypatch, name, attribute, default):
        monkeypatch.delenv(name, raising=False)
        assert getattr(Settings(), attribute) == default
        monkeypatch.setenv(name, "7")
        assert getattr(Settings(), attribute) == 7

    @pytest.mark.parametrize(("name", "attribute", "default"), DEFAULTS)
    def test_malformed_values_name_the_variable(self, monkeypatch, name, attribute, default):
        monkeypatch.setenv(name, "soon")
        with pytest.raises(SettingsError, match=f"{name} must be an integer, got 'soon'"):
            Settings()

    @pytest.mark.parametrize(
        "name",
        ["AEGIS_CYCLE_TIMEOUT_SECONDS", "AEGIS_ENGINE_STALE_INTERVALS", "AEGIS_ENGINE_MAX_BACKOFF_SECONDS"],
    )
    def test_zero_is_rejected(self, monkeypatch, name):
        monkeypatch.setenv(name, "0")
        with pytest.raises(SettingsError, match=f"{name} must be at least 1"):
            Settings()

    def test_a_lease_shorter_than_three_seconds_is_rejected(self, monkeypatch):
        monkeypatch.setenv("AEGIS_LEADER_LEASE_SECONDS", "2")
        with pytest.raises(SettingsError, match="AEGIS_LEADER_LEASE_SECONDS must be at least 3"):
            Settings()

    def test_shutdown_grace_may_be_zero_but_must_fit_the_stop_timeout(self, monkeypatch):
        monkeypatch.setenv("AEGIS_SHUTDOWN_GRACE_SECONDS", "0")
        assert Settings().shutdown_grace_seconds == 0
        monkeypatch.setenv("AEGIS_SHUTDOWN_GRACE_SECONDS", "16")
        with pytest.raises(SettingsError, match="AEGIS_SHUTDOWN_GRACE_SECONDS must be at most 15"):
            Settings()
