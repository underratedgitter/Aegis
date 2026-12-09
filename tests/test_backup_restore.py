"""A backup restores to exactly the state it captured, principals included."""

import shutil
import sqlite3
from pathlib import Path

from aegis.rbac import hash_token
from aegis.storage import Store, backup_database

SIDE_FILES = ("-wal", "-shm")


def _restore(backup: Path, database: Path) -> None:
    """The documented procedure: drop the old WAL and shared-memory files, copy the backup over."""
    for suffix in SIDE_FILES:
        Path(f"{database}{suffix}").unlink(missing_ok=True)
    shutil.copyfile(backup, database)


def test_a_restored_backup_returns_the_rows_it_captured(tmp_path):
    database = tmp_path / "data" / "aegis.db"
    store = Store(str(database))
    store.upsert_incident("inc-1", "Checkout errors", "high", "service:checkout", {"value": 1})
    store.create_principal("alice", "approver", hash_token("alice-token"))
    store.add_audit("approve", {"incident_id": "inc-1", "approver": "alice"})

    backup = Path(backup_database(str(database), str(tmp_path / "backups" / "aegis-1.db")))

    # Work after the backup, left in the WAL; the crash image keeps -wal and -shm as a
    # killed pod would, because the restore has to discard them.
    store.upsert_incident("inc-2", "Late incident", "low", "service:late", {"value": 2})
    store.create_principal("mallory", "viewer", hash_token("mallory-token"))
    crashed = tmp_path / "crashed"
    crashed.mkdir()
    for suffix in ("", *SIDE_FILES):
        if Path(f"{database}{suffix}").exists():
            shutil.copyfile(f"{database}{suffix}", crashed / f"aegis.db{suffix}")
    store.close()
    assert (crashed / "aegis.db-wal").exists()

    _restore(backup, crashed / "aegis.db")

    restored = Store(str(crashed / "aegis.db"))
    try:
        assert [row["id"] for row in restored.list_incidents()] == ["inc-1"]
        assert restored.get_incident("inc-1")["title"] == "Checkout errors"
        assert [p["name"] for p in restored.list_principals()] == ["alice"]
        assert restored.principal_by_token_hash(hash_token("alice-token")) is not None
        assert restored.principal_by_token_hash(hash_token("mallory-token")) is None
        entries, total = restored.audit_entries()
        assert (total, entries[0]["action"]) == (1, "approve")
        assert restored.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        restored.close()


def test_a_backup_is_a_standalone_database_file(tmp_path):
    database = tmp_path / "aegis.db"
    store = Store(str(database))
    store.upsert_incident("inc-1", "Checkout errors", "high", "service:checkout", {"value": 1})
    backup = backup_database(str(database), str(tmp_path / "out" / "copy.db"))
    store.close()

    assert not Path(f"{backup}-wal").exists()
    db = sqlite3.connect(backup)
    try:
        assert db.execute("SELECT id FROM incidents").fetchall() == [("inc-1",)]
    finally:
        db.close()
