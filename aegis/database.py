"""Which store the control plane uses: PostgreSQL when AEGIS_DATABASE_URL is set, else SQLite."""

from __future__ import annotations

import errno
import os
import sqlite3
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from aegis.storage import Store

if TYPE_CHECKING:
    from aegis.settings import Settings


# What SQLite reports when it cannot open, read or write its files.
ACCESS_CODES = (sqlite3.SQLITE_PERM, sqlite3.SQLITE_READONLY, sqlite3.SQLITE_IOERR, sqlite3.SQLITE_CANTOPEN)


def check_sqlite(database: str) -> None:
    """
    Open the store and commit one write that changes nothing; raises what SQLite raises.

    Only a real write tells: file modes say nothing about a full volume, and SQLite can write
    in places that look read-only. It holds for this moment; the volume can still fill up later.
    """
    store = Store(database)
    try:
        store.db.execute("BEGIN IMMEDIATE")
        version = int(store.db.execute("PRAGMA user_version").fetchone()[0])
        store.db.execute(f"PRAGMA user_version = {version}")
        store.db.commit()
    finally:
        store.close()


def storage_problem(error: Exception, database: str) -> str | None:
    """What is wrong with the storage of `database` and what to do, when that explains `error`."""
    code = getattr(error, "sqlite_errorcode", 0) & 0xFF  # the primary code of an extended one
    number = error.errno if isinstance(error, OSError) else None
    if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
        if not os.path.exists(database):
            return None
        return (
            f"{database} is damaged or not a SQLite database. Move it away and restore a backup "
            "(docs/operations.md)."
        )
    directory = Path(database).parent
    while not os.path.exists(directory) and directory != directory.parent:
        directory = directory.parent
    if code == sqlite3.SQLITE_FULL or number in (errno.ENOSPC, errno.EDQUOT):
        return _full(directory)
    if code not in ACCESS_CODES and number not in (errno.EACCES, errno.EPERM, errno.EROFS):
        return None
    volume = os.statvfs(directory)
    if volume.f_flag & os.ST_RDONLY:
        return f"{directory} is on a read-only file system. Mount the volume read-write."
    if problem := _access_problem(directory, database):
        return problem
    # SQLite reports a full volume as a plain I/O error when it cannot create its -shm file.
    return _full(directory) if volume.f_bavail == 0 else None


def _full(directory: Path) -> str:
    return f"the volume at {directory} is full. Free some space on it or make it larger."


def _access_problem(directory: Path, database: str) -> str | None:
    """The first of the directory and SQLite's files that this process may not read or write."""
    for path in (directory, *(Path(f"{database}{suffix}") for suffix in ("", "-wal", "-shm"))):
        needed = os.R_OK | os.W_OK | (os.X_OK if path == directory else 0)
        if os.path.exists(path) and not os.access(path, needed):
            break
    else:
        return None
    uid, found = os.getuid(), os.stat(path)
    mode = stat.S_IMODE(found.st_mode)
    verb = "writable" if os.access(path, os.R_OK) else "readable"
    problem = f"{path} is not {verb} by uid {uid} (owner {found.st_uid}:{found.st_gid}, mode {mode:04o})."
    owner_bits = needed << 6
    chmod = f"chmod u+rw{'x' if needed & os.X_OK else ''} {path}"
    if found.st_uid == uid:
        return f"{problem} That uid owns it, so change its mode: {chmod}"
    advice = (
        f"{problem} On Kubernetes, storage that ignores the pod's fsGroup needs "
        "persistence.fixOwnership=true in the Helm chart, or the deploy/k8s/fix-ownership component "
        f"with Kustomize (docs/kubernetes.md). Elsewhere, make uid {uid} its owner."
    )
    if mode & owner_bits != owner_bits:
        advice += f" The new owner also needs another mode: {chmod}"
    return advice


def open_store(settings: Settings) -> Store:
    """The configured store: PostgreSQL when `AEGIS_DATABASE_URL` is set, else SQLite at `db_path`."""
    if settings.database_url:
        from aegis.pg_storage import PostgresStore

        return PostgresStore(
            settings.database_url, settings.max_evidence_history, settings.signal_event_interval
        )
    return Store(settings.db_path, settings.max_evidence_history, settings.signal_event_interval)
