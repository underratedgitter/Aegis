"""Which store the control plane uses: PostgreSQL when AEGIS_DATABASE_URL is set, else SQLite."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from aegis.storage import Store

if TYPE_CHECKING:
    from aegis.settings import Settings


def unwritable_path(database: str) -> str | None:
    """
    Why this process cannot keep a SQLite database at `database`, and what to do; None if it can.

    SQLite writes -wal and -shm files next to the database, so the directory counts as well.
    """
    directory = Path(database).parent
    while not os.path.exists(directory) and directory != directory.parent:
        directory = directory.parent
    blocked = [
        path
        for path in (Path(f"{database}{suffix}") for suffix in ("", "-wal", "-shm"))
        if os.path.exists(path) and not os.access(path, os.W_OK)
    ]
    if not os.access(directory, os.W_OK | os.X_OK):
        blocked = [directory]
    if not blocked:
        return None
    owner = os.stat(blocked[0])
    return (
        f"{blocked[0]} is not writable by uid {os.getuid()} (owner {owner.st_uid}:{owner.st_gid}, "
        f"mode {stat.S_IMODE(owner.st_mode):04o}). On Kubernetes, storage that ignores the pod's "
        "fsGroup needs persistence.fixOwnership=true in the Helm chart, or the "
        "deploy/k8s/fix-ownership component with Kustomize (docs/kubernetes.md). Elsewhere, make "
        f"uid {os.getuid()} its owner."
    )


def open_store(settings: Settings) -> Store:
    """The configured store: PostgreSQL when `AEGIS_DATABASE_URL` is set, else SQLite at `db_path`."""
    if settings.database_url:
        from aegis.pg_storage import PostgresStore

        return PostgresStore(
            settings.database_url, settings.max_evidence_history, settings.signal_event_interval
        )
    return Store(settings.db_path, settings.max_evidence_history, settings.signal_event_interval)
