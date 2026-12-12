"""AEGIS_DATABASE_URL selects PostgreSQL; without it SQLite stays the default."""

import sys

import pytest

from aegis import storage
from aegis.database import open_store
from aegis.settings import Settings, SettingsError
from aegis.storage import MIGRATIONS, Store

URL = "postgresql://aegis:s3cret-pw@db.internal:5432/aegis"


def test_sqlite_is_the_default_store(tmp_path):
    local = open_store(Settings(db_path=str(tmp_path / "aegis.db")))

    assert type(local) is Store
    assert (tmp_path / "aegis.db").exists()


@pytest.mark.parametrize("url", [URL, URL.replace("postgresql", "postgres")])
def test_a_postgres_url_is_accepted(url):
    assert Settings(database_url=url).database_url == url


@pytest.mark.parametrize("url", ["sqlite:///aegis.db", "mysql://u:p@host/db", "db.internal/aegis"])
def test_any_other_url_refuses_to_start_without_echoing_it(url):
    with pytest.raises(SettingsError) as error:
        Settings(database_url=url)

    assert "AEGIS_DATABASE_URL" in str(error.value)
    assert url not in str(error.value)


def test_the_url_carries_a_password_so_it_stays_out_of_repr():
    assert "s3cret-pw" not in repr(Settings(database_url=URL))


def test_the_url_is_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("AEGIS_DATABASE_URL", URL)

    assert Settings().database_url == URL


def test_a_missing_driver_says_how_to_install_it(monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg", None)
    monkeypatch.delitem(sys.modules, "aegis.pg_storage", raising=False)

    with pytest.raises(RuntimeError, match=r"aegis\[postgres\]"):
        open_store(Settings(database_url=URL))


def test_the_database_error_classes_cover_sqlite():
    import sqlite3

    assert sqlite3.Error in storage.DATABASE_ERRORS
    assert sqlite3.IntegrityError in storage.INTEGRITY_ERRORS


def test_every_sqlite_migration_has_a_postgres_counterpart():
    pytest.importorskip("psycopg")
    from aegis import pg_storage

    assert len(pg_storage.MIGRATIONS) == len(MIGRATIONS)
