"""python -m aegis.migrate_main copies an SQLite database into an empty PostgreSQL database."""

import sqlite3
from pathlib import Path

import pytest
from approvals import finish, reserve

from aegis import migrate_main
from aegis.migrate_main import TABLES, main
from aegis.models import ExecutionState
from aegis.storage import MIGRATIONS, Store


def snapshot(store):
    return {
        "incidents": store.list_incidents(),
        "events": store.events("inc-1") + store.events("inc-2"),
        "executions": store.executions("inc-1"),
        "audit": store.audit_entries()[0],
        "principals": store.list_principals(),
        "pauses": store.notification_pauses(),
        "windows": store.notification_windows(),
        "deliveries": store.notification_deliveries(),
    }


def populate(path):
    """A database with at least one row in every table."""
    store = Store(path, signal_event_interval=0)
    store.upsert_incident("inc-1", "Slow", "high", "svc:a", {"rule": "latency", "text": "é % ?"})
    store.upsert_incident("inc-2", "Down", "low", "svc:b", {"rule": "down"})
    store.merge_incident("inc-1", {"investigation": {"hypothesis": "h"}}, status="approved")
    store.add_event("inc-1", "note", "hello", {"k": [1, 2]})
    reserve(store, "key-1", "inc-1", target="checkout", parameters={"fault": "latency"}, approver="alice")
    finish(store, "key-1", ExecutionState.SUCCEEDED, 1, {"ok": True})
    store.add_audit("approve", {"incident_id": "inc-1", "approver": "alice"}, client_ip="203.0.113.9")
    store.create_principal("Bob", "viewer", "hash-b")
    store.set_notification_paused("slack", True)
    store.set_notification_windows("webhook", "22:00-07:00")
    store.record_notification_delivery("slack", "detected", "sent", "inc-1")
    store.trial_started_at()
    expected = snapshot(store)
    store.close()
    return expected


def test_the_table_list_covers_every_table_of_the_schema(tmp_path):
    store = Store(str(tmp_path / "aegis.db"))
    tables = {
        row[0]
        for row in store.db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    }
    store.close()

    assert set(TABLES) == tables


@pytest.fixture
def source(tmp_path):
    path = str(tmp_path / "aegis.db")
    return path, populate(path)


class TestMigration:
    def test_every_row_arrives_with_its_id(self, source, postgres_url, monkeypatch, capsys):
        pytest.importorskip("psycopg")
        from aegis.pg_storage import PostgresStore

        path, expected = source
        monkeypatch.setenv("AEGIS_DATABASE_URL", postgres_url)

        assert main([path]) == 0

        target = PostgresStore(postgres_url)
        assert snapshot(target) == expected
        output = capsys.readouterr().out
        assert "incidents: 2" in output
        assert "s3cret" not in output
        # New rows continue after the copied ids.
        target.add_event("inc-1", "note", "after", {})
        target.create_principal("carol", "viewer", "hash-c")
        assert target.events("inc-1")[-1]["id"] > max(e["id"] for e in expected["events"])
        assert {p["name"]: p["id"] for p in target.list_principals()}["carol"] > expected["principals"][0]["id"]
        target.close()

    def test_the_source_is_left_unchanged(self, source, postgres_url, monkeypatch):
        path, _ = source
        monkeypatch.setenv("AEGIS_DATABASE_URL", postgres_url)
        before = Path(path).read_bytes()

        assert main([path]) == 0

        assert Path(path).read_bytes() == before

    def test_a_target_that_already_holds_data_is_refused(self, source, postgres_url, monkeypatch, capsys):
        from aegis.pg_storage import PostgresStore

        path, _ = source
        monkeypatch.setenv("AEGIS_DATABASE_URL", postgres_url)
        existing = PostgresStore(postgres_url)
        existing.upsert_incident("keep", "Keep", "low", "svc:z", {})
        existing.close()

        assert main([path]) == 1

        assert "not empty" in capsys.readouterr().err
        check = PostgresStore(postgres_url)
        assert [i["id"] for i in check.list_incidents()] == ["keep"]
        check.close()

    def test_a_failure_part_way_leaves_the_target_empty(self, source, postgres_url, monkeypatch, capsys):
        from aegis.pg_storage import PostgresStore

        path, _ = source
        monkeypatch.setenv("AEGIS_DATABASE_URL", postgres_url)
        monkeypatch.setattr(migrate_main, "TABLES", (*TABLES, "no_such_table"))

        assert main([path]) == 1

        assert "migration failed" in capsys.readouterr().err
        check = PostgresStore(postgres_url)
        assert check.list_incidents() == []
        assert check.list_principals() == []
        check.close()


class TestRefusals:
    def test_it_needs_a_database_url(self, source, monkeypatch, capsys):
        path, _ = source
        monkeypatch.delenv("AEGIS_DATABASE_URL", raising=False)

        assert main([path]) == 2

        assert "AEGIS_DATABASE_URL" in capsys.readouterr().err

    def test_usage_is_one_optional_path(self, capsys):
        assert main(["a", "b"]) == 2

        assert "usage" in capsys.readouterr().err

    def test_a_missing_source_is_reported(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("AEGIS_DATABASE_URL", "postgresql://u:s3cret@127.0.0.1:1/db")

        assert main([str(tmp_path / "nowhere.db")]) == 1

        assert "not found" in capsys.readouterr().err

    def test_a_source_from_an_older_schema_is_not_copied(self, tmp_path, monkeypatch, capsys):
        path = tmp_path / "old.db"
        db = sqlite3.connect(path)
        db.execute("CREATE TABLE incidents (id TEXT)")
        db.execute("PRAGMA user_version = 3")
        db.commit()
        db.close()
        monkeypatch.setenv("AEGIS_DATABASE_URL", "postgresql://u:s3cret@127.0.0.1:1/db")

        assert main([str(path)]) == 1

        error = capsys.readouterr().err
        assert f"schema version 3, expected {len(MIGRATIONS)}" in error
        assert "s3cret" not in error

    def test_an_unreachable_postgres_is_reported_without_the_url(self, source, monkeypatch, capsys):
        pytest.importorskip("psycopg")
        path, _ = source
        monkeypatch.setenv("AEGIS_DATABASE_URL", "postgresql://u:s3cret@127.0.0.1:1/db")

        assert main([path]) == 1

        error = capsys.readouterr().err
        assert "migration failed" in error
        assert "s3cret" not in error
