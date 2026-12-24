"""
Shared test configuration.

The control plane builds its Store at import time from AEGIS_DB_PATH. Without
this, the suite wrote into the real ./data/aegis.db, so a run's outcome depended
on rows left behind by earlier runs (a resolved incident would turn the fixture's
insert into a UNIQUE violation). Pointing the tests at a throwaway database keeps
them reproducible and leaves the demo's own data untouched.

This must run before any test module imports aegis.control_plane; pytest imports
conftest.py first, so setting the environment here is early enough.
"""

import os
import tempfile
import uuid
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import pytest

_TMP_DIR = tempfile.mkdtemp(prefix="aegis-tests-")

os.environ["AEGIS_DB_PATH"] = str(Path(_TMP_DIR) / "aegis.db")
os.environ.setdefault("AEGIS_LOG_DIR", str(Path(_TMP_DIR) / "logs"))
# Starlette's TestClient sends "Host: testserver", which the Host-header allowlist refuses by default.
os.environ["AEGIS_ALLOWED_HOSTS"] = "testserver"
# Remediation retries must not make failure-path tests sleep.
os.environ.setdefault("AEGIS_REMEDIATION_BACKOFF_MS", "0")

# The suite must never authenticate by accident against a developer's real key.
os.environ.pop("AEGIS_API_KEY", None)
# Nor may a developer's PostgreSQL replace the throwaway SQLite database.
os.environ.pop("AEGIS_DATABASE_URL", None)
os.environ.pop("AEGIS_SERVICE_KEY", None)
# Nor trust a developer's proxy setting.
os.environ.pop("AEGIS_FORWARDED_ALLOW_IPS", None)
# Nor talk to a developer's AI gateway.
os.environ.pop("OPENAI_BASE_URL", None)
os.environ.pop("AEGIS_OPENAI_CA_FILE", None)


@pytest.fixture(autouse=True)
def _close_stores(monkeypatch):
    """Close every Store a test opens, so no SQLite connection outlives its test.

    The control plane's own module-level store is built at import, before this runs,
    and is left alone.
    """
    from aegis.storage import Store

    opened: list[Store] = []
    original = Store.__init__

    def tracking(self, *args, **kwargs):
        original(self, *args, **kwargs)
        opened.append(self)

    monkeypatch.setattr(Store, "__init__", tracking)
    yield
    for store in opened:
        store.close()  # closing twice is harmless


@pytest.fixture(autouse=True)
def _fresh_overview_cache():
    """The overview is cached for a poll interval; a test must not read an earlier test's answer."""
    from aegis import control_plane

    control_plane._overview_cache.clear()
    yield
    control_plane._overview_cache.clear()


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """Start every test with empty rate-limit buckets; requests from earlier tests must not leak in."""
    from aegis import control_plane

    control_plane._rate_limits.clear()
    yield
    control_plane._rate_limits.clear()


@pytest.fixture
def postgres_url():
    """A connection URL to an empty private schema of the PostgreSQL in AEGIS_TEST_DATABASE_URL.

    The schema is dropped afterwards, so the database itself is never touched. The tests that
    use it are skipped without that variable; the CI job that provides a PostgreSQL service
    sets AEGIS_REQUIRE_POSTGRES, so a missing database fails there instead of skipping.
    """
    base = os.environ.get("AEGIS_TEST_DATABASE_URL")
    if not base:
        if os.environ.get("AEGIS_REQUIRE_POSTGRES"):
            pytest.fail("AEGIS_REQUIRE_POSTGRES is set but AEGIS_TEST_DATABASE_URL is not")
        pytest.skip("AEGIS_TEST_DATABASE_URL is not set")
    psycopg = pytest.importorskip("psycopg")
    schema = f"aegis_test_{uuid.uuid4().hex}"
    with psycopg.connect(base, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')
    parts = urlsplit(base)
    query = [*parse_qsl(parts.query), ("options", f"-csearch_path={schema}")]
    try:
        yield urlunsplit(parts._replace(query=urlencode(query)))
    finally:
        with psycopg.connect(base, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA "{schema}" CASCADE')


@pytest.fixture(params=["sqlite", "postgres"])
def make_store(request, tmp_path):
    """Opens the same database again on each call, on whichever backend the case runs."""
    from aegis.storage import Store

    opened = []

    def make(**options):
        if request.param == "sqlite":
            store = Store(str(tmp_path / "aegis.db"), **options)
        else:
            pytest.importorskip("psycopg")
            from aegis.pg_storage import PostgresStore

            store = PostgresStore(request.getfixturevalue("postgres_url"), **options)
        opened.append(store)
        return store

    yield make
    for store in opened:
        store.close()


@pytest.fixture
def store(make_store):
    return make_store(signal_event_interval=0)
