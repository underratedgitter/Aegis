"""Which store the control plane uses: PostgreSQL when AEGIS_DATABASE_URL is set, else SQLite."""

from __future__ import annotations

from typing import TYPE_CHECKING

from aegis.storage import Store

if TYPE_CHECKING:
    from aegis.settings import Settings


def open_store(settings: Settings) -> Store:
    """The configured store: PostgreSQL when `AEGIS_DATABASE_URL` is set, else SQLite at `db_path`."""
    if settings.database_url:
        from aegis.pg_storage import PostgresStore

        return PostgresStore(
            settings.database_url, settings.max_evidence_history, settings.signal_event_interval
        )
    return Store(settings.db_path, settings.max_evidence_history, settings.signal_event_interval)
