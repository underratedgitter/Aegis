"""Copy an SQLite database into an empty PostgreSQL one: python -m aegis.migrate_main [SQLITE_PATH].

The target is AEGIS_DATABASE_URL; the source defaults to AEGIS_DB_PATH and is opened read-only.
Everything is copied in one transaction, so a failure leaves PostgreSQL empty.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import quote

from aegis.settings import Settings
from aegis.storage import DATABASE_ERRORS, MIGRATIONS

if TYPE_CHECKING:
    from aegis.pg_storage import PostgresStore

# Parents before children is not needed (no foreign keys); this is just a stable order.
TABLES = (
    "incidents",
    "events",
    "remediation_executions",
    "audit_log",
    "notification_state",
    "notification_deliveries",
    "principals",
    "leader_lease",
    "installation",
)
# Tables whose id PostgreSQL generates: after copying explicit ids the sequence must catch up.
IDENTITY_TABLES = ("events", "remediation_executions", "audit_log", "notification_deliveries", "principals")
BATCH_ROWS = 1000


class MigrationError(Exception):
    """The copy cannot start or its result does not match the source."""


FAILURES: tuple[type[Exception], ...] = (MigrationError, OSError, *DATABASE_ERRORS)


def _open_source(path: str) -> sqlite3.Connection:
    if not Path(path).is_file():
        raise MigrationError(f"database not found: {path}")
    source = sqlite3.connect(f"file:{quote(path)}?mode=ro", uri=True)
    version = int(source.execute("PRAGMA user_version").fetchone()[0])
    if version != len(MIGRATIONS):
        source.close()
        raise MigrationError(
            f"{path} is at schema version {version}, expected {len(MIGRATIONS)}; "
            "start the control plane of this release on it once, then migrate"
        )
    return source


def migrate(source: sqlite3.Connection, url: str) -> dict[str, int]:
    """Copy every table of `source` into the PostgreSQL database at `url`; returns the row counts."""
    from aegis.pg_storage import PostgresStore

    target = PostgresStore(url)
    try:
        with target.lock:
            try:
                for table in TABLES:
                    if target.db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                        raise MigrationError(f"the PostgreSQL database is not empty ({table} has rows)")
                counts = {table: _copy(source, target, table) for table in TABLES}
                for table in IDENTITY_TABLES:
                    target.db.execute(
                        f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                        f"COALESCE(MAX(id), 1), MAX(id) IS NOT NULL) FROM {table}"
                    )
                target.db.commit()
            except BaseException:
                target.db.rollback()
                raise
    finally:
        target.close()
    return counts


def _copy(source: sqlite3.Connection, target: PostgresStore, table: str) -> int:
    rows = source.execute(f"SELECT * FROM {table}")
    columns = [column[0] for column in rows.description]
    insert = f"INSERT INTO {table}({','.join(columns)}) VALUES ({','.join('?' * len(columns))})"
    copied = 0
    while batch := rows.fetchmany(BATCH_ROWS):
        target.db.executemany(insert, batch)
        copied += len(batch)
    stored = int(target.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    if stored != copied:
        raise MigrationError(f"{table}: copied {copied} rows but PostgreSQL holds {stored}")
    return copied


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        print("usage: python -m aegis.migrate_main [SQLITE_PATH]", file=sys.stderr)
        return 2
    settings = Settings()
    if not settings.database_url:
        print("AEGIS_DATABASE_URL must name the PostgreSQL database to copy into", file=sys.stderr)
        return 2
    try:
        source = _open_source(argv[0] if argv else settings.db_path)
        try:
            counts = migrate(source, settings.database_url)
        finally:
            source.close()
    except FAILURES as exc:
        # A driver error can quote the connection string; the type is enough to act on.
        detail = exc if isinstance(exc, MigrationError | OSError) else type(exc).__name__
        print(f"migration failed: {detail}", file=sys.stderr)
        return 1
    for table, count in counts.items():
        print(f"{table}: {count}")
    return 0


def cli() -> None:
    sys.exit(main(sys.argv[1:]))


if __name__ == "__main__":
    cli()
