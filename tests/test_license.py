"""License keys: signed by the vendor, verified offline, and never a reason to stop working."""

import dataclasses
import importlib.util
import json
import stat
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from aegis import control_plane
from aegis import license as aegis_license
from aegis.license import LicenseError, license_status, read_license
from aegis.settings import Settings

ROOT = Path(__file__).resolve().parent.parent
START = datetime(2027, 1, 1, tzinfo=UTC)


def _load_admin():
    spec = importlib.util.spec_from_file_location("license_admin", ROOT / "scripts" / "license_admin.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


admin = _load_admin()


@pytest.fixture
def signing_key(tmp_path, monkeypatch):
    """The path of a fresh signing key whose public half is built into Aegis for this test."""
    path = tmp_path / "signing.pem"
    monkeypatch.setattr(aegis_license, "PUBLIC_KEY", admin.keygen(path))
    return path


@pytest.fixture
def issue(signing_key):
    def make(last_day=date(2027, 12, 31), customer="Example Ltd", plan="production"):
        return admin.issue(signing_key.read_text(), customer, plan, last_day, START)

    return make


def _status(key="", now=START):
    return license_status(key, START.isoformat(), now)


class TestTrial:
    @pytest.mark.parametrize(
        ("elapsed", "state", "days_left", "attention"),
        [
            (timedelta(0), "trial", 30, False),
            (timedelta(days=22), "trial", 8, False),
            (timedelta(days=23), "trial", 7, True),
            (timedelta(days=30) - timedelta(seconds=1), "trial", 1, True),
            (timedelta(days=30), "trial_expired", 0, True),
            (timedelta(days=400), "trial_expired", 0, True),
        ],
    )
    def test_it_counts_down_and_ends_after_thirty_days(self, elapsed, state, days_left, attention):
        status = _status(now=START + elapsed)

        assert (status.state, status.days_left, status.attention) == (state, days_left, attention)

    def test_a_blank_key_is_no_key(self):
        assert _status("  \n").state == "trial"

    def test_the_start_is_recorded_once_and_survives_a_restart(self, make_store):
        first = make_store()
        started = first.trial_started_at()
        assert first.trial_started_at() == started
        first.close()

        assert make_store().trial_started_at() == started


class TestLicense:
    def test_a_valid_key_names_the_customer_and_its_last_day(self, issue):
        status = _status(issue())

        assert (status.state, status.customer, status.plan) == ("licensed", "Example Ltd", "production")
        assert status.license_id
        assert "through 2027-12-31" in status.message
        assert status.attention is False

    def test_it_outlives_the_trial(self, issue):
        assert _status(issue(), START + timedelta(days=100)).state == "licensed"

    def test_the_last_day_is_covered_to_its_end(self, issue):
        key = issue(last_day=date(2027, 3, 31))

        assert _status(key, datetime(2027, 3, 31, 23, 59, 59, tzinfo=UTC)).state == "licensed"
        ended = _status(key, datetime(2027, 4, 1, tzinfo=UTC))
        assert (ended.state, ended.days_left, ended.attention) == ("expired", 0, True)
        assert "ended on 2027-03-31" in ended.message

    def test_renewal_is_announced_thirty_days_ahead(self, issue):
        key = issue(last_day=date(2027, 3, 31))

        assert _status(key, datetime(2027, 3, 1, tzinfo=UTC)).attention is False
        assert _status(key, datetime(2027, 3, 2, tzinfo=UTC)).attention is True

    def test_whitespace_from_pasting_is_ignored(self, issue):
        assert _status(f"  {issue()}\n").state == "licensed"


class TestRefusedKeys:
    def test_a_key_signed_by_someone_else_is_invalid(self, issue, monkeypatch, tmp_path):
        key = issue()
        monkeypatch.setattr(aegis_license, "PUBLIC_KEY", admin.keygen(tmp_path / "other.pem"))

        status = _status(key)

        assert (status.state, status.customer, status.attention) == ("invalid", None, True)
        assert "signature" in status.message
        assert key not in status.message

    def test_changed_claims_are_refused(self, issue):
        header, _, signature = issue().split(".")
        _, other_claims, _ = issue(customer="Someone Else").split(".")

        assert _status(f"{header}.{other_claims}.{signature}").state == "invalid"

    @pytest.mark.parametrize("key", ["nonsense", "a.b.c", "é", "x" * 5000])
    def test_garbage_is_invalid_not_an_error(self, signing_key, key):
        assert _status(key).state == "invalid"

    def test_other_algorithms_are_refused(self, signing_key):
        claims = {"iss": "aegis-license", "sub": "x", "jti": "1", "plan": "p", "exp": 4102444800}

        assert _status(jwt.encode(claims, "", algorithm="none")).state == "invalid"
        assert _status(jwt.encode(claims, "s" * 32, algorithm="HS256")).state == "invalid"

    @pytest.mark.parametrize(
        "change",
        [{"iss": "other"}, {"sub": " "}, {"plan": 7}, {"jti": ""}, {"exp": "soon"}, {"exp": 10**30}, {"exp": None}],
    )
    def test_signed_but_malformed_claims_are_refused(self, signing_key, change):
        claims = {"iss": "aegis-license", "sub": "x", "jti": "1", "plan": "p", "exp": 4102444800, **change}
        # jwt.encode refuses some of these itself, so sign the raw payload.
        key = jwt.api_jws.encode(json.dumps(claims).encode(), signing_key.read_text(), algorithm="EdDSA")

        assert _status(key).state == "invalid"

    def test_a_build_without_a_public_key_accepts_nothing(self, issue):
        with pytest.raises(LicenseError, match="no license public key"):
            read_license(issue(), "")


class TestControlPlane:
    @pytest.fixture
    def client(self):
        return TestClient(control_plane.app)

    def _use(self, monkeypatch, key):
        monkeypatch.setattr(
            control_plane, "settings", dataclasses.replace(control_plane.settings, license_key=key)
        )

    def test_an_installation_without_a_key_reports_its_trial(self, client, monkeypatch):
        self._use(monkeypatch, "")

        body = client.get("/api/license").json()

        assert (body["state"], body["days_left"], body["customer"]) == ("trial", 30, None)

    def test_the_key_itself_is_never_returned(self, client, monkeypatch, signing_key):
        last_day = datetime.now(UTC).date() + timedelta(days=365)
        key = admin.issue(signing_key.read_text(), "Example Ltd", "production", last_day, datetime.now(UTC))
        self._use(monkeypatch, key)

        response = client.get("/api/license")

        assert response.json()["state"] == "licensed"
        assert key not in response.text

    def test_the_status_needs_the_api_key(self, client, monkeypatch):
        monkeypatch.setattr(control_plane, "API_KEY", "admin-key-for-this-test")

        assert client.get("/api/license").status_code == 401

    def test_the_rest_of_the_api_works_with_an_ended_trial_or_a_bad_key(self, client, monkeypatch):
        monkeypatch.setattr(control_plane.store, "trial_started_at", lambda: "2020-01-01T00:00:00+00:00")
        for key, state in (("", "trial_expired"), ("nonsense", "invalid")):
            self._use(monkeypatch, key)

            assert client.get("/api/license").json()["state"] == state
            assert client.get("/api/overview").status_code == 200
            assert client.post("/api/engine/run-once").status_code == 200

    def test_the_key_is_kept_out_of_the_settings_repr(self, monkeypatch):
        monkeypatch.setenv("AEGIS_LICENSE_KEY", "header.claims.signature")

        assert "header.claims.signature" not in repr(Settings())


class TestIssuing:
    def test_the_private_key_is_owner_only_and_never_overwritten(self, tmp_path, capsys):
        path = tmp_path / "signing.pem"

        assert admin.main(["keygen", str(path)]) == 0
        original = path.read_bytes()
        output = capsys.readouterr()

        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert "BEGIN PUBLIC KEY" in output.out
        assert "PRIVATE" not in output.out + output.err
        assert admin.main(["keygen", str(path)]) == 1
        assert path.read_bytes() == original

    def test_the_signing_key_cannot_be_created_in_the_repository(self, capsys):
        path = ROOT / "signing-test.pem"

        assert admin.main(["keygen", str(path)]) == 1

        assert not path.exists()
        assert "outside the repository" in capsys.readouterr().err

    def test_the_command_prints_only_the_key(self, signing_key, capsys):
        last_day = (datetime.now(UTC).date() + timedelta(days=365)).isoformat()

        code = admin.main(
            ["issue", "--signing-key", str(signing_key), "--customer", "Example Ltd", "--expires", last_day]
        )

        assert code == 0
        granted = read_license(capsys.readouterr().out, aegis_license.PUBLIC_KEY)
        assert (granted.customer, granted.plan) == ("Example Ltd", "production")

    def test_a_key_the_product_would_refuse_is_not_issued(self, signing_key, monkeypatch):
        monkeypatch.setattr(aegis_license, "PUBLIC_KEY", "")

        with pytest.raises(admin.AdminError, match="PUBLIC_KEY"):
            admin.issue(signing_key.read_text(), "Example Ltd", "production", date(2027, 12, 31), START)

    @pytest.mark.parametrize("customer", ["", "  ", "a\nb", "x" * 121])
    def test_an_unusable_customer_name_is_refused(self, issue, customer):
        with pytest.raises(admin.AdminError, match="customer"):
            issue(customer=customer)

    def test_a_past_expiry_is_refused(self, issue):
        with pytest.raises(admin.AdminError, match="in the past"):
            issue(last_day=date(2026, 12, 31))

    def test_a_file_that_is_not_a_signing_key_is_refused(self, signing_key):
        with pytest.raises(admin.AdminError, match="Ed25519"):
            admin.issue("not a key", "Example Ltd", "production", date(2027, 12, 31), START)


def test_the_shipped_public_key_is_empty_or_an_ed25519_public_key():
    if aegis_license.PUBLIC_KEY:
        key = jwt.get_algorithm_by_name("EdDSA").prepare_key(aegis_license.PUBLIC_KEY)
        assert isinstance(key, Ed25519PublicKey)
