"""SQLite storage with proper type hints and connection management.

`Store` is the SQLite backend and the default. `aegis.pg_storage.PostgresStore` subclasses it
for PostgreSQL and overrides only what is dialect-specific; `aegis.database.open_store` picks
one from the settings.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from aegis.alert_instances import Tracking
from aegis.memory import rank
from aegis.models import (
    ALERTMANAGER_ROOT_PREFIX,
    ExecutionState,
    Severity,
    approved_revision,
    recommendation_revision,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterator, Sequence

    from aegis.alert_instances import AlertInstance

try:
    import psycopg
except ImportError:  # the PostgreSQL driver is the optional `postgres` extra
    DATABASE_ERRORS: tuple[type[Exception], ...] = (sqlite3.Error,)
    INTEGRITY_ERRORS: tuple[type[Exception], ...] = (sqlite3.IntegrityError,)
else:
    DATABASE_ERRORS = (sqlite3.Error, psycopg.Error)
    INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)

# A result row: sqlite3.Row, or a mapping for PostgreSQL.
Row = sqlite3.Row | dict[str, Any]


class Cursor(Protocol):
    """The part of a DB-API cursor the store reads results from."""

    @property
    def rowcount(self) -> int:
        """Rows changed by the last statement."""

    def fetchone(self) -> Any:
        """The next row, or None."""

    def fetchall(self) -> Any:
        """All remaining rows."""


class Database(Protocol):
    """The part of a DB-API connection the store uses; sqlite3.Connection satisfies it."""

    @property
    def total_changes(self) -> int:
        """Rows changed since the connection opened."""

    def execute(self, sql: str, parameters: Sequence[Any] = ..., /) -> Cursor:
        """Run one statement."""

    def commit(self) -> None:
        """End the transaction, keeping its changes."""

    def rollback(self) -> None:
        """End the transaction, discarding its changes."""

    def close(self) -> None:
        """Close the connection."""


BUSY_TIMEOUT_MS = 10_000
# Events returned for an incident unless the caller asks for another page size.
DEFAULT_EVENT_LIMIT = 100
# Recent detected/signal events inspected when deciding whether another one is due.
SIGNAL_LOOKBACK = 200
# Finished incidents with other root causes, newest first, that are searched for a related one.
MEMORY_CANDIDATES = 500
# Fields of a finished incident that say what it was, what was done about it and how that went.
SUMMARY_FIELDS = (
    "title", "signal", "hypothesis", "action", "target", "fault", "verification",
    "resolution_note",
)
# Delivery history is for the Settings view, not an audit trail; keep it small.
NOTIFICATION_HISTORY_LIMIT = 200

# Incidents the agent has investigated. The same text appears in the partial index of
# migration 8 and in the count below: SQLite only uses the index for a matching expression.
_INVESTIGATED = "json_type(data_json, '$.investigation') IS NOT NULL"
_INVESTIGATED_COUNT_SQL = f"SELECT COUNT(*) FROM incidents WHERE {_INVESTIGATED}"
_FIND_ACTIVE_BY_ROOT_SQL = (
    "SELECT * FROM incidents WHERE root_cause_key = ? "
    "AND status NOT IN ('resolved', 'closed') "
    "ORDER BY last_seen DESC LIMIT 1"
)

# Ordered schema migrations. Entry N takes the database from user_version N-1 to N and holds
# single SQL statements; each entry is applied in one transaction. Never edit a released
# entry: append a new one.
MIGRATIONS: tuple[tuple[str, ...], ...] = (
    # 1: the original schema.
    (
        """CREATE TABLE IF NOT EXISTS incidents (
          id TEXT PRIMARY KEY,
          title TEXT NOT NULL,
          severity TEXT NOT NULL,
          status TEXT NOT NULL,
          root_cause_key TEXT NOT NULL,
          first_seen TEXT NOT NULL,
          last_seen TEXT NOT NULL,
          resolved_at TEXT,
          data_json TEXT NOT NULL DEFAULT '{}'
        )""",
        """CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          incident_id TEXT NOT NULL,
          at TEXT NOT NULL,
          kind TEXT NOT NULL,
          message TEXT NOT NULL,
          data_json TEXT NOT NULL DEFAULT '{}'
        )""",
        "CREATE INDEX IF NOT EXISTS events_incident_idx ON events(incident_id, id)",
        """CREATE TABLE IF NOT EXISTS remediation_executions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          idempotency_key TEXT NOT NULL UNIQUE,
          incident_id TEXT NOT NULL,
          action TEXT NOT NULL,
          target TEXT NOT NULL,
          parameters_json TEXT NOT NULL DEFAULT '{}',
          approver TEXT NOT NULL,
          state TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          started_at TEXT NOT NULL,
          finished_at TEXT,
          detail_json TEXT NOT NULL DEFAULT '{}'
        )""",
        """CREATE INDEX IF NOT EXISTS remediation_incident_idx
          ON remediation_executions(incident_id, id)""",
        """CREATE UNIQUE INDEX IF NOT EXISTS remediation_one_in_flight
          ON remediation_executions(target) WHERE state = 'in_flight'""",
    ),
    # 2: the audit log, previously an in-memory buffer lost on restart.
    (
        """CREATE TABLE audit_log (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          at TEXT NOT NULL,
          action TEXT NOT NULL,
          incident_id TEXT,
          approver TEXT,
          client_ip TEXT,
          request_id TEXT,
          detail_json TEXT NOT NULL DEFAULT '{}'
        )""",
        "CREATE INDEX audit_log_action_idx ON audit_log(action, id)",
        "CREATE INDEX audit_log_incident_idx ON audit_log(incident_id, id)",
    ),
    # 3: incident listing and the engine's active-incident scan filter on status, newest first.
    ("CREATE INDEX incidents_status_last_seen_idx ON incidents(status, last_seen)",),
    # 4: /metrics counts events by kind on every scrape.
    ("CREATE INDEX events_kind_idx ON events(kind)",),
    # 5: notification pause state survives restarts, and Settings has a delivery log.
    (
        """CREATE TABLE notification_state (
          destination TEXT PRIMARY KEY,
          paused INTEGER NOT NULL,
          updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE notification_deliveries (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          at TEXT NOT NULL,
          destination TEXT NOT NULL,
          event TEXT NOT NULL,
          result TEXT NOT NULL,
          incident_id TEXT
        )""",
    ),
    # 6: Settings can save quiet hours per destination; NULL means "use the configured value".
    ("ALTER TABLE notification_state ADD COLUMN windows TEXT",),
    # 7: named principals; only the hash of each bearer token is stored.
    (
        """CREATE TABLE principals (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL COLLATE NOCASE UNIQUE,
          role TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          disabled INTEGER NOT NULL DEFAULT 0
        )""",
    ),
    # 8: the engine looks an incident up by root cause on every signal, and the overview
    # counts investigated incidents. Without these each is a full scan that parses every
    # row's JSON under the store lock. The partial index holds only investigated rows and
    # is maintained by SQLite on every write path, so there is no counter to keep in sync.
    (
        "CREATE INDEX incidents_root_cause_idx ON incidents(root_cause_key, last_seen)",
        f"CREATE INDEX incidents_investigated_idx ON incidents(id) WHERE {_INVESTIGATED}",
    ),
    # 9: which replica leads. One row per role, holding the replica and when its claim lapses.
    (
        """CREATE TABLE leader_lease (
          name TEXT PRIMARY KEY,
          holder TEXT NOT NULL,
          expires_at TEXT NOT NULL
        )""",
    ),
    # 10: when this installation first ran, for the trial period.
    (
        """CREATE TABLE installation (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          trial_started_at TEXT NOT NULL
        )""",
    ),
    # 11: which run holds an execution, so only that run may send its fix or record its outcome.
    ("ALTER TABLE remediation_executions ADD COLUMN owner TEXT NOT NULL DEFAULT ''",),
)


CLOSED_STATUSES = ("resolved", "closed")
UNVERIFIABLE_APPROVAL = (
    "it does not record which version of the recommendation was reviewed (it may come from an "
    "earlier Aegis release); review it again"
)
# Nothing is approved yet, so a finished investigation decides the status.
_REVIEWABLE_STATUSES = frozenset({"open", "investigating", "recommendation_pending"})
# Open work first, finished incidents last, newest first within a status.
_STATUS_ORDER = (
    "ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'investigating' THEN 1 "
    "WHEN 'recommendation_pending' THEN 2 WHEN 'approved' THEN 3 WHEN 'executing' THEN 3 "
    "ELSE 4 END, last_seen DESC"
)
# What an incident list row needs from the stored data: the remediation's verification
# state, the runbooks the investigation cited and the recommendation to review. The evidence
# history stays in the row.
_SUMMARY_COLUMNS = (
    "id, title, severity, status, root_cause_key, first_seen, last_seen, resolved_at, "
    "json_extract(data_json, '$.remediation.verification.state') AS verification_state, "
    "json_extract(data_json, '$.recommendation') AS recommendation, "
    "(SELECT json_group_array(DISTINCT json_extract(e.value, '$.label')) "
    "FROM json_each(incidents.data_json, '$.investigation.evidence') AS e "
    "WHERE json_extract(e.value, '$.source') = 'runbook') AS runbooks"
)

SEVERITY_RANK = {severity.value: rank for rank, severity in enumerate(Severity)}


@dataclass(frozen=True)
class _Change:
    """What to write to an incident: top-level data keys to set, its status, timeline events."""

    data: dict[str, Any]
    status: str | None = None
    resolved_at: str | None = None
    events: tuple[tuple[str, str, dict[str, Any]], ...] = ()


def _withdrawal(incident: dict[str, Any], recommendation: dict[str, Any] | None) -> _Change | None:
    """Take back an approval that does not cover `recommendation`, or cannot be shown to.

    None when the approval still stands.
    """
    approved = approved_revision(incident["data"].get("approval"))
    if approved is None:
        return _withdrawn(incident, recommendation, UNVERIFIABLE_APPROVAL)
    if approved == recommendation_revision(recommendation):
        return None
    return _withdrawn(
        incident,
        recommendation,
        "the investigation now proposes "
        + ("a different action, which needs its own approval" if recommendation else "no automated fix"),
    )


def _withdrawn(incident: dict[str, Any], recommendation: dict[str, Any] | None, reason: str) -> _Change:
    """The change that takes an approval back and leaves `recommendation` to be reviewed.

    The approval itself is never edited: it is removed from the incident and kept whole in the
    timeline.
    """
    approval = incident["data"].get("approval") or {}
    return _Change(
        {"approval": None},
        status="recommendation_pending" if recommendation else "open",
        events=((
            "approval_withdrawn",
            f"Approval from {approval.get('approver') or 'an unnamed operator'} withdrawn: {reason}",
            {"approval": approval, "recommendation": recommendation},
        ),),
    )


def _released(incident: dict[str, Any]) -> _Change:
    """Give back an "executing" incident whose action did not complete, so it can be retried.

    It returns to approved, unless an investigation that finished meanwhile proposes another
    action or the approval cannot be tied to what was reviewed: then the approval is withdrawn.
    """
    return _withdrawal(incident, incident["data"].get("recommendation")) or _Change({}, status="approved")


def utc_now() -> str:
    """Return current UTC time as ISO format string."""
    return datetime.now(UTC).isoformat()


def _principal_row(row: Row | None) -> dict[str, Any] | None:
    """A principal row as a dictionary, with the integer ``disabled`` as a boolean."""
    if row is None:
        return None
    principal = dict(row)
    principal["disabled"] = bool(principal["disabled"])
    return principal


def _summary(memory: dict[str, Any]) -> str:
    """An incident as a short text: signals, hypothesis, fix and outcome."""
    # Without the kind in front ("service:"), which unrelated root causes share.
    subject = memory["root_cause_key"].rpartition(":")[2]
    return " ".join([subject, *(str(memory[field]) for field in SUMMARY_FIELDS if memory[field])])


class Store:
    """Thread-safe SQLite storage for incidents and events."""

    # The few places where the SQL differs between backends; PostgresStore overrides them.
    _investigated_count_sql = _INVESTIGATED_COUNT_SQL
    _summary_columns = _SUMMARY_COLUMNS
    # Appended to the read of a read-modify-write. SQLite locks the whole database instead.
    _row_lock = ""
    _principal_name_order = "name COLLATE NOCASE"
    # Whether several processes use one database, so leader election and cross-process locks apply.
    shared = False

    @staticmethod
    def _json_value(path: str) -> str:
        """SQL for the value at a dotted path inside an incident's `data_json`."""
        return f"json_extract(data_json, '$.{path}')"

    def __init__(
        self, path: str, max_evidence: int = 100, signal_event_interval: float = 60.0
    ):
        self.max_evidence = max(1, max_evidence)  # [-0:] would keep everything
        self.signal_event_interval = max(0.0, signal_event_interval)
        self.lock = threading.RLock()
        self.db: Database = self._connect(path)
        try:
            self._migrate()
        except BaseException:
            self.db.close()
            raise

    def _lock_key(self, key: str) -> None:
        """Take a lock on `key` that lasts until the transaction ends.

        SQLite has one writer at a time, so starting the write transaction before the first read
        keeps every other connection out. A transaction still open here is what a failed write
        left behind; its caller already saw the error.
        """
        self.db.rollback()
        self.db.execute("BEGIN IMMEDIATE")

    @contextmanager
    def _exclusive(self, key: str) -> Iterator[None]:
        """Run a read-modify-write that no other connection may interleave with, then commit it.

        The body's changes are rolled back if it raises. Not reentrant: the body must not call a
        store method that opens its own.
        """
        self._lock_key(key)
        try:
            yield
        except BaseException:
            self.db.rollback()
            raise
        self.db.commit()

    def acquire_lease(self, name: str, holder: str, ttl_seconds: float) -> bool:
        """Take or renew the lease `name` for `holder`; False while another holder's has not lapsed.

        One statement does the check and the write, so of any number of replicas calling at
        once exactly one gets True.
        """
        now = datetime.now(UTC)
        with self.lock:
            changed = self.db.execute(
                "INSERT INTO leader_lease(name,holder,expires_at) VALUES(?,?,?) "
                "ON CONFLICT(name) DO UPDATE SET holder = excluded.holder, "
                "expires_at = excluded.expires_at "
                "WHERE leader_lease.holder = excluded.holder OR leader_lease.expires_at < ?",
                (name, holder, (now + timedelta(seconds=ttl_seconds)).isoformat(), now.isoformat()),
            ).rowcount
            self.db.commit()
        return changed == 1

    def release_lease(self, name: str, holder: str) -> None:
        """Give up the lease at once so another replica need not wait for it to lapse."""
        with self.lock:
            self.db.execute("DELETE FROM leader_lease WHERE name = ? AND holder = ?", (name, holder))
            self.db.commit()

    def trial_started_at(self) -> str:
        """When this installation first ran: recorded on the first call and never changed."""
        query = "SELECT trial_started_at FROM installation WHERE id = 1"
        with self.lock:
            row = self.db.execute(query).fetchone()
            if row is None:
                # Replicas may start together: the first insert wins and everyone reads it back.
                self.db.execute(
                    "INSERT INTO installation(id,trial_started_at) VALUES(1,?) ON CONFLICT(id) DO NOTHING",
                    (utc_now(),),
                )
                self.db.commit()
                row = self.db.execute(query).fetchone()
        return str(row["trial_started_at"])

    def lease_holder(self, name: str) -> str | None:
        """Who holds the lease now, or None when nobody does or it has lapsed."""
        with self.lock:
            row = self.db.execute(
                "SELECT holder FROM leader_lease WHERE name = ? AND expires_at >= ?",
                (name, utc_now()),
            ).fetchone()
        return None if row is None else str(row["holder"])

    def _connect(self, path: str) -> Database:
        """Open the database file and enable WAL so readers do not block the writer.

        WAL with synchronous=NORMAL cannot corrupt the database on a crash; at worst the
        last transactions before a power loss are rolled back. The busy timeout waits out
        brief lock contention.
        """
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(path, check_same_thread=False, timeout=BUSY_TIMEOUT_MS / 1000)
        db.row_factory = sqlite3.Row
        try:
            db.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = NORMAL")
        except BaseException:
            db.close()
            raise
        return db

    @property
    def change_count(self) -> int:
        """Rows this connection has inserted, updated or deleted; a cheap "did anything change"."""
        return int(self.db.total_changes)

    def ping(self) -> None:
        """Raise sqlite3.Error if the database cannot be queried."""
        with self.lock:
            self.db.execute("SELECT 1").fetchone()

    def size_bytes(self) -> int:
        """Size of the main database file (the write-ahead log is not counted)."""
        with self.lock:
            pages, page_size = self.db.execute(
                "SELECT page_count, page_size FROM pragma_page_count, pragma_page_size"
            ).fetchone()
        return int(pages * page_size)

    def _schema_version(self) -> int:
        return int(self.db.execute("PRAGMA user_version").fetchone()[0])

    def _migrate(self) -> None:
        """Bring the database up to the latest schema version, one transaction per migration.

        The version lives in `PRAGMA user_version`. A database written before versioning
        existed reads 0 and runs migration 1, whose statements are all `IF NOT EXISTS`.
        """
        latest = len(MIGRATIONS)
        with self.lock:
            current = self._schema_version()
            if current > latest:
                raise RuntimeError(
                    f"database schema version {current} is newer than this build supports "
                    f"({latest}); upgrade Aegis instead of opening it with an older release"
                )
            for version in range(current + 1, latest + 1):
                self._apply_migration(version)

    def _apply_migration(self, version: int) -> None:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            # Another process may have applied it while this one waited for the write lock.
            if self._schema_version() < version:
                for statement in MIGRATIONS[version - 1]:
                    self.db.execute(statement)
                self.db.execute(f"PRAGMA user_version = {version}")
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def _row(self, row: Row | None) -> dict[str, Any] | None:
        """Convert a database row to a dictionary."""
        if row is None:
            return None
        result = dict(row)
        result["data"] = json.loads(result.pop("data_json") or "{}")
        return result

    def _rows(self, rows: list[Row]) -> list[dict[str, Any]]:
        """Convert multiple database rows to dictionaries."""
        converted = (self._row(row) for row in rows)
        return [row for row in converted if row is not None]

    def list_incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        """List incidents ordered by status priority and recency."""
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM incidents ORDER BY CASE status WHEN 'open' THEN 0 "
                "WHEN 'investigating' THEN 1 WHEN 'recommendation_pending' THEN 2 "
                "WHEN 'approved' THEN 3 WHEN 'executing' THEN 3 ELSE 4 END, last_seen DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return self._rows(rows)

    def query_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], int]:
        """One page of incident summaries and how many incidents match the filters.

        `search` is a case-insensitive substring of the title or root-cause key. Rows
        carry the summary fields only; `data` holds just the remediation verification
        state and the runbooks cited, so listing does not read every incident's evidence
        history. Use `get_incident` for the whole record.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if severity:
            clauses.append("severity = ?")
            params.append(severity)
        if search:
            escaped = search.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append(
                "(LOWER(title) LIKE ? ESCAPE '\\' OR LOWER(root_cause_key) LIKE ? ESCAPE '\\')"
            )
            params.extend([f"%{escaped}%"] * 2)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.lock:
            total = self.db.execute(
                f"SELECT COUNT(*) FROM incidents {where}", params
            ).fetchone()[0]
            rows = self.db.execute(
                f"SELECT {self._summary_columns} FROM incidents {where} {_STATUS_ORDER} "
                "LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        return [self._summary(row) for row in rows], total

    @staticmethod
    def _summary(row: Row) -> dict[str, Any]:
        result = dict(row)
        state = result.pop("verification_state")
        labels = json.loads(result.pop("runbooks") or "[]")
        recommendation = json.loads(result.pop("recommendation") or "null")
        data: dict[str, Any] = {}
        if state is not None:
            data["remediation"] = {"verification": {"state": state}}
        if labels:
            data["investigation"] = {
                "evidence": [{"source": "runbook", "label": label} for label in labels]
            }
        if result["status"] == "recommendation_pending" and recommendation:
            data["recommendation"] = recommendation
        result["data"] = data
        return result

    def active_incidents(self) -> list[dict[str, Any]]:
        """Every incident that is not resolved or closed, with no row limit."""
        marks = ",".join("?" * len(CLOSED_STATUSES))
        with self.lock:
            rows = self.db.execute(
                f"SELECT * FROM incidents WHERE status NOT IN ({marks}) {_STATUS_ORDER}",
                CLOSED_STATUSES,
            ).fetchall()
            return self._rows(rows)

    def iter_incidents(self, batch_size: int = 200) -> Iterator[dict[str, Any]]:
        """Every incident, oldest first, read in batches so an export never loads the table.

        The store lock is held per batch, not across the iteration, so a slow consumer
        does not block the engine.
        """
        last_rowid = 0
        while True:
            with self.lock:
                rows = self.db.execute(
                    "SELECT rowid AS _rowid, * FROM incidents WHERE rowid > ? ORDER BY rowid LIMIT ?",
                    (last_rowid, batch_size),
                ).fetchall()
                batch = self._rows(rows)
            if not rows:
                return
            last_rowid = rows[-1]["_rowid"]
            for incident in batch:
                incident.pop("_rowid", None)
                yield incident

    def investigated_count(self) -> int:
        """Number of incidents the agent has investigated."""
        with self.lock:
            return int(self.db.execute(self._investigated_count_sql).fetchone()[0])

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        """Get a single incident by ID."""
        with self.lock:
            return self._row(
                self.db.execute(
                    "SELECT * FROM incidents WHERE id = ?", (incident_id,)
                ).fetchone()
            )

    def find_active_by_root(self, root_cause_key: str) -> dict[str, Any] | None:
        """Find the most recent active incident with a given root cause key."""
        with self.lock:
            row = self.db.execute(_FIND_ACTIVE_BY_ROOT_SQL, (root_cause_key,)).fetchone()
            return self._row(row)

    def similar_incidents(
        self, root_cause_key: str, exclude_id: str, limit: int = 3
    ) -> list[dict[str, Any]]:
        """Finished incidents like the one named by `exclude_id`: those with the same root cause,
        newest first, then those whose summary reads most like it.

        Only the fields that make a usable memory are returned: what the agent
        concluded, what was proposed, and whether that fix verified. The evidence
        history stays in the row, so an investigation can cite a past incident
        without loading its whole record.
        """
        limit = max(1, min(int(limit), 20))
        finished = "id != ? AND status IN ('resolved', 'closed')"
        with self.lock:
            found = self._memories(
                f"root_cause_key = ? AND {finished}", (root_cause_key, exclude_id), limit
            )
            current = self._memories("id = ?", (exclude_id,), 1)
            if len(found) == limit or not current:
                return found
            others = self._memories(
                f"root_cause_key != ? AND {finished}", (root_cause_key, exclude_id), MEMORY_CANDIDATES
            )
        related = rank(_summary(current[0]), [_summary(other) for other in others])
        return found + [others[index] for index in related[: limit - len(found)]]

    def _memories(self, where: str, parameters: tuple[str, ...], limit: int) -> list[dict[str, Any]]:
        """The newest incidents matching a condition, reduced to what makes a usable memory."""
        value = self._json_value
        rows = self.db.execute(
            "SELECT id, title, severity, root_cause_key, first_seen, resolved_at, "
            f"{value('latest_evidence.rule')} AS signal, "
            f"{value('investigation.hypothesis')} AS hypothesis, "
            f"{value('investigation.confidence')} AS confidence, "
            f"{value('recommendation.action')} AS action, "
            f"{value('recommendation.target')} AS target, "
            f"{value('recommendation.parameters.fault')} AS fault, "
            f"{value('remediation.verification.state')} AS verification, "
            f"{value('resolution.note')} AS resolution_note "
            f"FROM incidents WHERE {where} "
            "ORDER BY COALESCE(resolved_at, last_seen) DESC LIMIT ?",
            (*parameters, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    def upsert_incident(
        self,
        incident_id: str,
        title: str,
        severity: str,
        root_cause_key: str,
        evidence: dict[str, Any],
    ) -> tuple[dict[str, Any], bool]:
        """
        Insert a new incident or update an existing active one.

        Returns:
            Tuple of (incident_dict, created_flag)
        """
        with self.lock:
            with self._exclusive("incidents"):
                existing = self.find_active_by_root(root_cause_key)
                written = self._upsert(existing, incident_id, title, severity, root_cause_key, evidence)
            return self.get_incident(written) or {}, existing is None

    def record_alert(
        self,
        incident_id: str,
        title: str,
        severity: str,
        root_cause_key: str,
        evidence: dict[str, Any],
        instance: AlertInstance,
        *,
        reopen_seconds: int,
    ) -> tuple[dict[str, Any], str]:
        """File a firing alert: mark its instance and open, reopen or refresh the incident.

        All in one transaction, so a resolution arriving meanwhile sees either all or none of it.

        Returns:
            The incident, and "opened", "reopened", "updated", or "stale" for a notification
            older than what is recorded, which changes nothing.
        """
        with self.lock:
            with self._exclusive("incidents"):
                latest = self._latest_by_root(root_cause_key)
                tracking = self._tracking(latest) if latest else Tracking({})
                known = tracking.instances.get(instance.key)
                if latest and instance.is_older_than(known):
                    return latest, "stale"
                outcome = "updated"
                existing = latest
                if latest and latest["status"] in CLOSED_STATUSES:
                    if self._reopen(latest, reopen_seconds):
                        outcome = "reopened"
                    else:
                        existing, known, tracking = None, None, Tracking({})
                if existing is None:
                    outcome = "opened"
                # A redelivery adds nothing to the history.
                repeat = bool(
                    known and known["status"] == "firing" and known["starts_at"] == instance.starts_at
                )
                tracking.put(instance.key, instance.record("firing", known))
                written = self._upsert(
                    existing, incident_id, title, severity, root_cause_key, evidence,
                    extra=tracking.data(), repeat=repeat,
                )
            return self.get_incident(written) or {}, outcome

    def resolve_alert(
        self, root_cause_key: str, instance: AlertInstance, *, resolvable: Collection[str]
    ) -> tuple[dict[str, Any] | None, str]:
        """Mark one alert instance resolved, and the incident once none is left firing.

        A resolution for an instance that was never seen, or older than its recorded episode,
        changes nothing.

        Returns:
            The incident, and "resolved" when it closed, "updated" when it stays active, or
            "ignored".
        """
        with self.lock:
            with self._exclusive("incidents"):
                current = self._latest_by_root(root_cause_key)
                if current is None:
                    return None, "ignored"
                tracking = self._tracking(current)
                known = tracking.instances.get(instance.key)
                if known is None or known["status"] == "resolved" or instance.is_older_than(known):
                    return current, "ignored"
                tracking.put(instance.key, instance.record("resolved", known))
                # Recorded even on a finished incident, so a later reopening starts from the truth.
                if current["status"] in CLOSED_STATUSES:
                    self._write_change(current, _Change(tracking.data()))
                    return current, "ignored"
                firing = tracking.firing()
                if not firing and tracking.complete and current["status"] in resolvable:
                    outcome = "resolved"
                    change = _Change(
                        tracking.data(), "resolved", utc_now(),
                        (("resolved", "Alertmanager reports the alert resolved", {}),),
                    )
                else:
                    outcome = "updated"
                    message = f"Alertmanager reports one instance resolved; {firing} still firing"
                    if not tracking.complete:
                        message += (
                            ". Aegis could not track every instance, so resolve this incident by hand"
                        )
                    change = _Change(
                        tracking.data(), events=(("alert_instance_resolved", message, {}),)
                    )
                self._write_change(current, change)
            return self.get_incident(current["id"]), outcome

    def rewrite_alert_incidents(
        self,
        rewrite: Callable[
            [dict[str, Any], list[dict[str, Any]], int],
            tuple[dict[str, Any], list[dict[str, Any]]] | None,
        ],
    ) -> int:
        """Apply `rewrite` to every stored Alertmanager incident and its events, one at a time.

        `rewrite` returns the incident and the events to write back, or None to leave them.

        Returns:
            The number of incidents rewritten.
        """
        with self.lock:
            rows = self.db.execute(
                "SELECT id FROM incidents WHERE root_cause_key LIKE ?", (ALERTMANAGER_ROOT_PREFIX + "%",)
            ).fetchall()
        rewritten = 0
        for row in rows:
            with self.lock, self._exclusive("incidents"):
                current = self._locked_incident(row["id"])
                if current is None:
                    continue
                events = [
                    {
                        "id": event["id"],
                        "kind": event["kind"],
                        "message": event["message"],
                        "data": json.loads(event["data_json"] or "{}"),
                    }
                    for event in self.db.execute(
                        "SELECT id, kind, message, data_json FROM events WHERE incident_id = ?", (row["id"],)
                    ).fetchall()
                ]
                result = rewrite(current, events, self.max_evidence)
                if result is None:
                    continue
                incident, changed = result
                self.db.execute(
                    "UPDATE incidents SET title = ?, root_cause_key = ?, data_json = ? WHERE id = ?",
                    (incident["title"], incident["root_cause_key"], json.dumps(incident["data"]), row["id"]),
                )
                for event in changed:
                    self.db.execute(
                        "UPDATE events SET message = ?, data_json = ? WHERE id = ?",
                        (event["message"], json.dumps(event["data"]), event["id"]),
                    )
                rewritten += 1
        return rewritten

    def _tracking(self, incident: dict[str, Any]) -> Tracking:
        """Inside `_exclusive`: the incident's alert instances."""
        reopened = self.db.execute(
            "SELECT 1 FROM events WHERE incident_id = ? AND kind = 'reopened' LIMIT 1", (incident["id"],)
        ).fetchone()
        # A closed incident is about to be reopened: its history holds the earlier episode too.
        closed = incident["status"] in CLOSED_STATUSES
        return Tracking.load(incident["data"], self.max_evidence, reopened=closed or reopened is not None)

    def _latest_by_root(self, root_cause_key: str) -> dict[str, Any] | None:
        """Inside `_exclusive`: the root cause's active incident, else its most recent one."""
        found = self.find_active_by_root(root_cause_key)
        if found is None:
            found = self._row(
                self.db.execute(
                    "SELECT * FROM incidents WHERE root_cause_key = ? ORDER BY last_seen DESC LIMIT 1",
                    (root_cause_key,),
                ).fetchone()
            )
        return self._locked_incident(found["id"]) if found else None

    def _reopen(self, incident: dict[str, Any], cooldown: int) -> bool:
        """Inside `_exclusive`: reopen an incident that resolved within `cooldown` seconds."""
        resolved_at = incident["resolved_at"]
        if cooldown <= 0 or incident["status"] != "resolved" or not resolved_at:
            return False
        if datetime.fromisoformat(resolved_at) < datetime.now(UTC) - timedelta(seconds=cooldown):
            return False
        self.db.execute(
            "UPDATE incidents SET status = 'open', resolved_at = NULL WHERE id = ?", (incident["id"],)
        )
        self.add_event(
            incident["id"],
            "reopened",
            f"Signal returned within {cooldown}s of resolution; reopened instead of opening a new incident",
            commit=False,
        )
        return True

    def _upsert(
        self,
        existing: dict[str, Any] | None,
        incident_id: str,
        title: str,
        severity: str,
        root_cause_key: str,
        evidence: dict[str, Any],
        *,
        extra: dict[str, Any] | None = None,
        repeat: bool = False,
    ) -> str:
        """Inside `_exclusive`: write evidence to `existing`, or insert a new incident.

        Returns:
            The ID of the incident written.
        """
        now = utc_now()
        if existing:
            history = existing["data"].get("evidence", [])
            if not repeat:
                history = [*history, evidence]
            merged = {
                **existing["data"],
                **(extra or {}),
                "latest_evidence": evidence,
                "evidence": history[-self.max_evidence :],
            }
            # A higher-severity rule firing on the same root (latency, then checkout
            # down) must not leave the incident understated; severity never goes down.
            raised = SEVERITY_RANK.get(severity, -1) > SEVERITY_RANK.get(existing["severity"], -1)
            self.db.execute(
                "UPDATE incidents SET last_seen = ?, data_json = ?, severity = ?, title = ? "
                "WHERE id = ?",
                (
                    now,
                    json.dumps(merged),
                    severity if raised else existing["severity"],
                    title if raised else existing["title"],
                    existing["id"],
                ),
            )
            if raised:
                self.add_event(
                    existing["id"],
                    "severity_raised",
                    f"Severity raised from {existing['severity']} to {severity}: {title}",
                    evidence,
                    commit=False,
                )
            if self._signal_event_due(existing["id"], evidence, now):
                self.add_event(
                    existing["id"], "signal", f"Signal still active: {title}", evidence,
                    commit=False,
                )
            return str(existing["id"])

        data = {"latest_evidence": evidence, "evidence": [evidence], **(extra or {})}
        self.db.execute(
            "INSERT INTO incidents(id,title,severity,status,root_cause_key,"
            "first_seen,last_seen,data_json) VALUES(?,?,?,?,?,?,?,?)",
            (incident_id, title, severity, "open", root_cause_key, now, now, json.dumps(data)),
        )
        self.add_event(
            incident_id, "detected", f"Incident detected: {title}", evidence, commit=False
        )
        return incident_id

    def _signal_event_due(self, incident_id: str, evidence: dict[str, Any], now: str) -> bool:
        """Whether a still-active signal deserves a timeline event.

        Evidence is appended on every poll, but the timeline only gets an event when
        this rule has not been recorded for the incident yet (a state change) or its
        last event is at least `signal_event_interval` seconds old. The check reads
        the stored events, so it holds across restarts.
        """
        rule = evidence.get("rule")
        rows = self.db.execute(
            "SELECT at, data_json FROM events WHERE incident_id = ? "
            "AND kind IN ('detected', 'signal') ORDER BY id DESC LIMIT ?",
            (incident_id, SIGNAL_LOOKBACK),
        ).fetchall()
        for row in rows:
            if json.loads(row["data_json"] or "{}").get("rule") != rule:
                continue
            elapsed = datetime.fromisoformat(now) - datetime.fromisoformat(row["at"])
            return elapsed.total_seconds() >= self.signal_event_interval
        return True

    def update_incident(self, incident_id: str, **fields: Any) -> dict[str, Any] | None:
        """Update incident fields."""
        allowed = {"title", "severity", "status", "last_seen", "resolved_at", "data_json"}
        updates = {key: value for key, value in fields.items() if key in allowed}
        if "data" in fields:
            updates["data_json"] = json.dumps(fields["data"])
        if not updates:
            return self.get_incident(incident_id)
        sql = ", ".join(f"{key} = ?" for key in updates)
        with self.lock:
            self.db.execute(
                f"UPDATE incidents SET {sql} WHERE id = ?",
                (*updates.values(), incident_id),
            )
            self.db.commit()
            return self.get_incident(incident_id)

    def merge_incident(
        self,
        incident_id: str,
        data: dict[str, Any] | None = None,
        *,
        status: str | None = None,
        resolved_at: str | None = None,
        only_if_status: Collection[str] | None = None,
        only_if: Callable[[dict[str, Any]], bool] | None = None,
        event: tuple[str, str, dict[str, Any]] | None = None,
    ) -> dict[str, Any] | None:
        """Atomically merge top-level keys into an incident's data and optionally set its status.

        The read-modify-write runs under the store lock, so it cannot overwrite
        evidence appended by ``upsert_incident`` between a caller's read and write.
        Prefer this over ``update_incident(data=...)`` with a previously read snapshot.

        Args:
            data: Top-level keys to set; keys not named here are left untouched.
            status: New status, if it should change.
            resolved_at: New resolution timestamp, if it should change.
            only_if_status: Apply the change only when the incident currently has
                one of these statuses.
            only_if: Apply the change only when this accepts the incident as stored
                now. It runs under the lock and must not call the store.
            event: A timeline event (kind, message, data) saved together with the change.

        Returns:
            The updated incident, or None if it is missing or a condition refused the change.
        """

        def decide(current: dict[str, Any]) -> _Change | None:
            if only_if_status is not None and current["status"] not in only_if_status:
                return None
            if only_if is not None and not only_if(current):
                return None
            return _Change(data or {}, status, resolved_at, (event,) if event else ())

        return self._change_incident(incident_id, decide)

    def record_investigation(self, incident_id: str, investigation: dict[str, Any]) -> None:
        """Store a finished investigation and its recommendation against the current status.

        Before an approval the recommendation decides the status: pending review, or open when
        there is nothing to approve. An approval stands only while the investigation proposes the
        approved action; otherwise it is withdrawn. Executing and finished incidents keep their
        status, see `finish_execution`.
        """
        recommendation = investigation["recommendation"]
        data = {"investigation": investigation, "recommendation": recommendation}

        def decide(current: dict[str, Any]) -> _Change:
            if current["status"] in _REVIEWABLE_STATUSES:
                return _Change(data, status="recommendation_pending" if recommendation else "open")
            withdrawal = _withdrawal(current, recommendation) if current["status"] == "approved" else None
            if withdrawal is None:
                return _Change(data)
            return replace(withdrawal, data={**data, **withdrawal.data})

        self._change_incident(incident_id, decide)

    def withdraw_approval(
        self, incident_id: str, approval: dict[str, Any], recommendation: dict[str, Any] | None, reason: str
    ) -> bool:
        """Send an approved incident back to review with `recommendation`; False if it moved on.

        Only the approval the caller judged is taken back, never one given since.
        """

        def decide(current: dict[str, Any]) -> _Change | None:
            if current["status"] != "approved" or (current["data"].get("approval") or {}) != approval:
                return None
            change = _withdrawn(current, recommendation, reason)
            return replace(change, data={**change.data, "recommendation": recommendation})

        return self._change_incident(incident_id, decide) is not None

    def withdraw_unverifiable_approvals(self) -> list[str]:
        """Send back to review every approval that cannot be tied to what a person reviewed.

        Call it at startup and on promotion: approvals from earlier releases are only as good as
        what those releases recorded.

        Returns:
            IDs of the incidents that went back to review.
        """

        def decide(current: dict[str, Any]) -> _Change | None:
            if current["status"] != "approved" or approved_revision(current["data"].get("approval")):
                return None
            return _withdrawn(current, current["data"].get("recommendation"), UNVERIFIABLE_APPROVAL)

        with self.lock:
            rows = self.db.execute("SELECT id FROM incidents WHERE status = 'approved'").fetchall()
        return [row["id"] for row in rows if self._change_incident(row["id"], decide)]

    def _change_incident(
        self, incident_id: str, decide: Callable[[dict[str, Any]], _Change | None]
    ) -> dict[str, Any] | None:
        """Read an incident, let `decide` choose the change, and write it, all under the lock.

        Returns:
            The updated incident, or None if it is missing or `decide` returned None.
        """
        with self.lock, self._exclusive("incidents"):
            current = self._locked_incident(incident_id)
            change = decide(current) if current else None
            if current is None or change is None:
                return None
            self._write_change(current, change)
            return self.get_incident(incident_id)

    def _locked_incident(self, incident_id: str) -> dict[str, Any] | None:
        """Read an incident inside `_exclusive`, keeping other writers off its row."""
        return self._row(
            self.db.execute(
                f"SELECT * FROM incidents WHERE id = ?{self._row_lock}", (incident_id,)
            ).fetchone()
        )

    def _write_change(self, current: dict[str, Any], change: _Change) -> None:
        """Write a change to the incident read by `_locked_incident`, in the same transaction."""
        updates: dict[str, Any] = {"data_json": json.dumps({**current["data"], **change.data})}
        if change.status is not None:
            updates["status"] = change.status
        if change.resolved_at is not None:
            updates["resolved_at"] = change.resolved_at
        sql = ", ".join(f"{key} = ?" for key in updates)
        self.db.execute(
            f"UPDATE incidents SET {sql} WHERE id = ?",
            (*updates.values(), current["id"]),
        )
        for kind, message, detail in change.events:
            self.add_event(current["id"], kind, message, detail, commit=False)

    def transition_status(self, incident_id: str, expected: str, new: str) -> bool:
        """Atomically move an incident from the expected status to a new one.

        Returns:
            True if this call made the transition, False if the incident was
            missing or no longer in the expected status.
        """
        with self.lock:
            cursor = self.db.execute(
                "UPDATE incidents SET status = ? WHERE id = ? AND status = ?",
                (new, incident_id, expected),
            )
            self.db.commit()
            return cursor.rowcount == 1

    def recover_interrupted_executions(self, stale_before: str | None = None) -> list[str]:
        """Take over the executions a crash interrupted, so their incidents can be retried.

        Without `stale_before` this assumes one process, so call it at startup, before anything
        can start a new execution. With replicas sharing the database another replica may be
        running a fix right now, so only reservations last touched before `stale_before` (an ISO
        time, older than any run can last) are taken over; younger ones are left to their owner.
        The incident and its reservation change together, so the run that lost them sends nothing
        more: it checks its reservation before every request.

        Returns:
            IDs of the incidents that were recovered.
        """
        with self.lock:
            rows = self.db.execute("SELECT id FROM incidents WHERE status = 'executing'").fetchall()
            recovered = [row["id"] for row in rows if self._recover_execution(row["id"], stale_before)]
            # Reservations whose incident is no longer executing would block their target for ever.
            self._interrupt_executions(
                *(("", ()) if stale_before is None else (" AND started_at < ?", (stale_before,)))
            )
            self.db.commit()
            return recovered

    def _recover_execution(self, incident_id: str, stale_before: str | None) -> bool:
        """Take over one executing incident; False when it moved on or its run may still be alive."""
        with self._exclusive("incidents"):
            incident = self._locked_incident(incident_id)
            if incident is None or incident["status"] != "executing":
                return False
            execution = self._execution(
                self.db.execute(
                    "SELECT * FROM remediation_executions WHERE incident_id = ? "
                    "ORDER BY started_at DESC, id DESC LIMIT 1",
                    (incident_id,),
                ).fetchone()
            )
            # An incident without a reservation was left by an earlier release that crashed between
            # its two writes: nothing was sent and nobody holds it.
            if (
                execution is not None
                and stale_before is not None
                and (execution["finished_at"] or execution["started_at"]) >= stale_before
            ):
                return False
            remediation = incident["data"].get("remediation") or {}
            if (
                execution is not None
                and execution["state"] == ExecutionState.SUCCEEDED
                and execution["idempotency_key"] != remediation.get("idempotency_key")
            ):
                # The action was applied and recorded; only the incident write was lost.
                self._write_change(incident, _Change(
                    {"remediation": execution["detail"]},
                    status="open",
                    events=((
                        "remediation_executed",
                        "Remediation completed before a control-plane restart; recovered its result.",
                        {"idempotency_key": execution["idempotency_key"]},
                    ),),
                ))
                return True
            self._interrupt_executions(" AND incident_id = ?", (incident_id,))
            released = _released(incident)
            self._write_change(incident, replace(released, events=((
                "recovery",
                "Remediation was interrupted by a control-plane restart; the action may or "
                "may not have been applied. Check the target, then retry Execute if needed.",
                {},
            ), *released.events)))
            return True

    def _interrupt_executions(self, where: str, parameters: tuple[str, ...]) -> None:
        """Mark in-flight reservations as unknown: nobody saw how they ended."""
        self.db.execute(
            f"UPDATE remediation_executions SET state = ?, finished_at = ?, detail_json = ? WHERE state = ?{where}",
            (
                ExecutionState.UNKNOWN.value,
                utc_now(),
                json.dumps({"error": "interrupted by a control-plane restart"}),
                ExecutionState.IN_FLIGHT.value,
                *parameters,
            ),
        )

    @staticmethod
    def _execution(row: Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        result = dict(row)
        result["parameters"] = json.loads(result.pop("parameters_json") or "{}")
        result["detail"] = json.loads(result.pop("detail_json") or "{}")
        return result

    def get_execution(self, idempotency_key: str) -> dict[str, Any] | None:
        """Get the execution record for an idempotency key."""
        with self.lock:
            return self._execution(
                self.db.execute(
                    "SELECT * FROM remediation_executions WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
            )

    def executions(self, incident_id: str) -> list[dict[str, Any]]:
        """Get an incident's execution records, oldest first."""
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM remediation_executions WHERE incident_id = ? ORDER BY id",
                (incident_id,),
            ).fetchall()
            return [item for item in (self._execution(row) for row in rows) if item is not None]

    def claim_execution(
        self,
        idempotency_key: str,
        incident_id: str,
        action: str,
        target: str,
        parameters: dict[str, Any],
        approver: str,
        *,
        owner: str,
        approval: dict[str, Any],
        max_per_window: int,
        window_seconds: int,
    ) -> tuple[str, dict[str, Any]]:
        """Reserve the right to run one approved action, enforcing the guardrails.

        One transaction checks that `approval` still stands, moves the incident to "executing" and
        records `owner` as the only run that may send the action, so there is no moment at which
        a withdrawn approval can still be claimed or a crash leaves half a reservation.

        Returns:
            ("claimed", row) when the caller may call the target now (a first claim, or
            a retry of an attempt that is known not to have applied); ("not_approved",
            incident) when the incident no longer carries this approval; ("existing", row)
            when the key was already claimed and must not be repeated; ("target_busy",
            row) when another execution is in flight on the target or for the incident;
            ("rate_limited", row) with the oldest execution still counted in the window.
        """
        with self.lock, self._exclusive("incidents"):
            incident = self._locked_incident(incident_id)
            existing = self.get_execution(idempotency_key)
            if existing and existing["state"] != ExecutionState.FAILED:
                return "existing", existing
            busy = self._in_flight(target, incident_id)
            if busy is not None:
                return "target_busy", busy
            if (
                incident is None
                or incident["status"] != "approved"
                or incident["data"].get("approval") != approval
            ):
                return "not_approved", incident or {}
            now = utc_now()
            cutoff = (datetime.fromisoformat(now) - timedelta(seconds=window_seconds)).isoformat()
            counted = self.db.execute(
                "SELECT * FROM remediation_executions WHERE target = ? AND started_at >= ? "
                "AND state != ? ORDER BY started_at",
                (target, cutoff, ExecutionState.FAILED.value),
            ).fetchall()
            if len(counted) >= max_per_window:
                return "rate_limited", self._execution(counted[0]) or {}
            # The unique key and the one-in-flight-per-target index make the database refuse a
            # second reservation whatever wrote the first, and a retry only takes a row that is
            # still failed.
            try:
                if existing:
                    taken = self.db.execute(
                        "UPDATE remediation_executions SET state = ?, approver = ?, owner = ?, attempts = 0, "
                        "started_at = ?, finished_at = NULL, detail_json = '{}' "
                        "WHERE idempotency_key = ? AND state = ?",
                        (
                            ExecutionState.IN_FLIGHT.value,
                            approver,
                            owner,
                            now,
                            idempotency_key,
                            ExecutionState.FAILED.value,
                        ),
                    ).rowcount
                else:
                    self.db.execute(
                        "INSERT INTO remediation_executions(idempotency_key,incident_id,action,target,"
                        "parameters_json,approver,owner,state,started_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (
                            idempotency_key,
                            incident_id,
                            action,
                            target,
                            json.dumps(parameters),
                            approver,
                            owner,
                            ExecutionState.IN_FLIGHT.value,
                            now,
                        ),
                    )
                    taken = 1
            except INTEGRITY_ERRORS:
                taken = 0
            if taken != 1:
                self.db.rollback()
                return self._lost_claim(idempotency_key, target, incident_id)
            self._write_change(incident, _Change({}, status="executing"))
            return "claimed", self.get_execution(idempotency_key) or {}

    def _in_flight(self, target: str, incident_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT * FROM remediation_executions WHERE state = ? AND (target = ? OR incident_id = ?)",
            (ExecutionState.IN_FLIGHT.value, target, incident_id),
        ).fetchone()
        return None if row is None else self._execution(row) or {}

    def _lost_claim(
        self, idempotency_key: str, target: str, incident_id: str
    ) -> tuple[str, dict[str, Any]]:
        """The answer for a claim another replica won: its row, as an existing or busy execution."""
        existing = self.get_execution(idempotency_key)
        if existing and existing["state"] != ExecutionState.FAILED:
            return "existing", existing
        return "target_busy", self._in_flight(target, incident_id) or {}

    def holds_execution(self, idempotency_key: str, owner: str) -> bool:
        """Whether `owner` may still send this action: its reservation was not taken over."""
        execution = self.get_execution(idempotency_key)
        return (
            execution is not None
            and execution["owner"] == owner
            and execution["state"] == ExecutionState.IN_FLIGHT
        )

    def finish_execution(
        self,
        idempotency_key: str,
        owner: str,
        state: ExecutionState,
        attempts: int,
        detail: dict[str, Any],
        *,
        approval: dict[str, Any],
    ) -> bool:
        """Record how `owner`'s execution ended, and what that means for the incident, together.

        `detail` is the full outcome kept for the audit trail; for a success it is also the
        incident's remediation. The incident only changes while it still carries `approval`: a
        success opens it, anything else gives an "executing" incident back. A result that arrives
        after a takeover is still recorded, unless another run has reserved the action since.

        Returns:
            False when the execution belongs to another run now or is already known to have
            succeeded: nothing was recorded.
        """
        with self.lock, self._exclusive("incidents"):
            row = self.get_execution(idempotency_key)
            incident = self._locked_incident(row["incident_id"]) if row else None
            updated = self.db.execute(
                "UPDATE remediation_executions SET state = ?, attempts = ?, finished_at = ?, "
                "detail_json = ? WHERE idempotency_key = ? AND owner = ? AND state != ?",
                (
                    state.value,
                    attempts,
                    utc_now(),
                    json.dumps(detail),
                    idempotency_key,
                    owner,
                    ExecutionState.SUCCEEDED.value,
                ),
            ).rowcount
            if updated != 1:
                return False
            if incident is None or incident["data"].get("approval") != approval:
                return True
            if state is ExecutionState.SUCCEEDED and incident["status"] in {"approved", "executing"}:
                self._write_change(incident, _Change({"remediation": detail}, status="open"))
            elif state is not ExecutionState.SUCCEEDED and incident["status"] == "executing":
                self._write_change(incident, _released(incident))
            return True

    def add_event(
        self,
        incident_id: str,
        kind: str,
        message: str,
        data: dict[str, Any] | None = None,
        commit: bool = True,
    ) -> None:
        """
        Add an event to an incident's timeline.

        Args:
            commit: Persist immediately. Pass False only when the caller already
                holds an open transaction that it commits itself.
        """
        with self.lock:
            self.db.execute(
                "INSERT INTO events(incident_id,at,kind,message,data_json) VALUES(?,?,?,?,?)",
                (incident_id, utc_now(), kind, message, json.dumps(data or {})),
            )
            if commit:
                self.db.commit()

    def events(
        self,
        incident_id: str,
        limit: int = DEFAULT_EVENT_LIMIT,
        before_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """A page of an incident's events, oldest first: the latest `limit`.

        Pass `before_id` (the first id of the page already held) to read the page before it.
        """
        with self.lock:
            rows = self.db.execute(
                "SELECT * FROM events WHERE incident_id = ? AND id < ? ORDER BY id DESC LIMIT ?",
                (incident_id, before_id if before_id is not None else 1 << 62, limit),
            ).fetchall()
        result = []
        for row in reversed(rows):
            item = dict(row)
            item["data"] = json.loads(item.pop("data_json") or "{}")
            result.append(item)
        return result

    def count_events(self, incident_id: str) -> int:
        """Number of events recorded for an incident."""
        with self.lock:
            return int(
                self.db.execute(
                    "SELECT COUNT(*) FROM events WHERE incident_id = ?", (incident_id,)
                ).fetchone()[0]
            )

    def prune(self, *, older_than_days: int) -> dict[str, int]:
        """Delete resolved or closed incidents finished more than `older_than_days` ago.

        Their events and remediation executions go with them, in one transaction. Active
        incidents are never touched, and neither is the audit log.

        Returns:
            How many incidents, events and executions were removed.
        """
        cutoff = (datetime.now(UTC) - timedelta(days=older_than_days)).isoformat()
        marks = ",".join("?" * len(CLOSED_STATUSES))
        old = (
            f"SELECT id FROM incidents WHERE status IN ({marks}) "
            "AND COALESCE(resolved_at, last_seen) < ?"
        )
        params = (*CLOSED_STATUSES, cutoff)
        with self.lock:
            try:
                events = self.db.execute(
                    f"DELETE FROM events WHERE incident_id IN ({old})", params
                ).rowcount
                executions = self.db.execute(
                    f"DELETE FROM remediation_executions WHERE incident_id IN ({old})", params
                ).rowcount
                incidents = self.db.execute(
                    f"DELETE FROM incidents WHERE id IN ({old})", params
                ).rowcount
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        return {"incidents": incidents, "events": events, "executions": executions}

    def notification_pauses(self) -> dict[str, bool]:
        """Persisted per-destination pause flags; missing rows mean not paused."""
        with self.lock:
            rows = self.db.execute(
                "SELECT destination, paused FROM notification_state"
            ).fetchall()
        return {row["destination"]: bool(row["paused"]) for row in rows}

    def set_notification_paused(self, destination: str, paused: bool) -> None:
        """Persist a pause so a control-plane restart does not silently resume alerts."""
        with self.lock:
            self.db.execute(
                "INSERT INTO notification_state(destination,paused,updated_at) VALUES(?,?,?)"
                " ON CONFLICT(destination) DO UPDATE SET paused=excluded.paused,"
                " updated_at=excluded.updated_at",
                (destination, int(paused), utc_now()),
            )
            self.db.commit()

    def notification_windows(self) -> dict[str, str]:
        """Saved quiet-window overrides; destinations without one use the configured value."""
        with self.lock:
            rows = self.db.execute(
                "SELECT destination, windows FROM notification_state WHERE windows IS NOT NULL"
            ).fetchall()
        return {row["destination"]: row["windows"] for row in rows}

    def set_notification_windows(self, destination: str, windows: str | None) -> None:
        """Save or clear (with None) one destination's quiet windows across restarts."""
        with self.lock:
            self.db.execute(
                "INSERT INTO notification_state(destination,paused,updated_at,windows)"
                " VALUES(?,?,?,?)"
                " ON CONFLICT(destination) DO UPDATE SET windows=excluded.windows,"
                " updated_at=excluded.updated_at",
                (destination, 0, utc_now(), windows),
            )
            self.db.commit()

    def record_notification_delivery(
        self,
        destination: str,
        event: str,
        result: str,
        incident_id: str | None = None,
        *,
        at: str | None = None,
    ) -> None:
        """Append one delivery outcome, keeping the newest bounded history."""
        with self.lock:
            self.db.execute(
                "INSERT INTO notification_deliveries(at,destination,event,result,incident_id)"
                " VALUES(?,?,?,?,?)",
                (at or utc_now(), destination, event, result, incident_id),
            )
            self.db.execute(
                "DELETE FROM notification_deliveries WHERE id NOT IN "
                "(SELECT id FROM notification_deliveries ORDER BY id DESC LIMIT ?)",
                (NOTIFICATION_HISTORY_LIMIT,),
            )
            self.db.commit()

    def notification_deliveries(
        self,
        limit: int = 20,
        destination: str | None = None,
        result: str | None = None,
        since: str | None = None,
        until: str | None = None,
    ) -> list[dict[str, Any]]:
        """Newest delivery outcomes first, optionally filtered, without payloads."""
        limit = max(1, min(limit, 100))
        clauses = []
        params: list[Any] = []
        if destination is not None:
            clauses.append("destination = ?")
            params.append(destination)
        if result is not None:
            clauses.append("result = ?")
            params.append(result)
        if since is not None:
            clauses.append("substr(at,1,10) >= ?")
            params.append(since)
        if until is not None:
            clauses.append("substr(at,1,10) <= ?")
            params.append(until)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.lock:
            rows = self.db.execute(
                "SELECT id, at, destination, event, result, incident_id"
                f" FROM notification_deliveries{where} ORDER BY id DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def clear_notification_deliveries(self) -> int:
        """Delete the delivery log and return how many rows were removed."""
        with self.lock:
            cleared = self.db.execute("DELETE FROM notification_deliveries").rowcount
            self.db.commit()
        return int(cleared)

    def create_principal(self, name: str, role: str, token_hash: str) -> dict[str, Any]:
        """Add a named principal; the caller supplies only the token's hash.

        Raises:
            INTEGRITY_ERRORS: the name or the token hash is already in use.
        """
        with self.lock:
            try:
                created = self.db.execute(
                    "INSERT INTO principals(name,role,token_hash,created_at) VALUES(?,?,?,?) "
                    "RETURNING id",
                    (name, role, token_hash, utc_now()),
                ).fetchone()
                self.db.commit()
            except INTEGRITY_ERRORS:
                self.db.rollback()
                raise
            row = self.db.execute(
                "SELECT id,name,role,created_at,disabled FROM principals WHERE id = ?",
                (created["id"],),
            ).fetchone()
        principal = _principal_row(row)
        assert principal is not None
        return principal

    def principal_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        """The enabled principal that hash belongs to, or None."""
        with self.lock:
            row = self.db.execute(
                "SELECT id,name,role FROM principals WHERE token_hash = ? AND disabled = 0",
                (token_hash,),
            ).fetchone()
        return None if row is None else dict(row)

    def list_principals(self) -> list[dict[str, Any]]:
        """Every principal, without its token hash, ordered by name."""
        with self.lock:
            rows = self.db.execute(
                "SELECT id,name,role,created_at,disabled FROM principals "
                f"ORDER BY {self._principal_name_order}"
            ).fetchall()
        return [principal for row in rows if (principal := _principal_row(row)) is not None]

    def set_principal_disabled(self, principal_id: int, disabled: bool) -> dict[str, Any] | None:
        """Enable or disable a principal; returns the updated row, or None if it does not exist."""
        with self.lock:
            cursor = self.db.execute(
                "UPDATE principals SET disabled = ? WHERE id = ?",
                (int(disabled), principal_id),
            )
            self.db.commit()
            if cursor.rowcount == 0:
                return None
            row = self.db.execute(
                "SELECT id,name,role,created_at,disabled FROM principals WHERE id = ?",
                (principal_id,),
            ).fetchone()
        return _principal_row(row)

    def rotate_principal_token(
        self, principal_id: int, token_hash: str
    ) -> dict[str, Any] | None:
        """Replace a principal's token hash; the old token stops working immediately."""
        with self.lock:
            cursor = self.db.execute(
                "UPDATE principals SET token_hash = ? WHERE id = ?",
                (token_hash, principal_id),
            )
            self.db.commit()
            if cursor.rowcount == 0:
                return None
            row = self.db.execute(
                "SELECT id,name,role,created_at,disabled FROM principals WHERE id = ?",
                (principal_id,),
            ).fetchone()
        return _principal_row(row)

    def add_audit(
        self,
        action: str,
        detail: dict[str, Any] | None = None,
        *,
        client_ip: str | None = None,
        request_id: str | None = None,
    ) -> int:
        """Durably record who did what; `detail` is kept whole, and its incident and approver are indexed."""
        detail = detail or {}
        incident_id = detail.get("incident_id")
        approver = detail.get("approver")
        with self.lock:
            inserted = self.db.execute(
                "INSERT INTO audit_log(at,action,incident_id,approver,client_ip,request_id,detail_json)"
                " VALUES(?,?,?,?,?,?,?) RETURNING id",
                (
                    utc_now(),
                    action,
                    None if incident_id is None else str(incident_id),
                    None if approver is None else str(approver),
                    client_ip,
                    request_id,
                    json.dumps(detail, default=str),
                ),
            ).fetchone()
            self.db.commit()
            return int(inserted["id"])

    def iter_audit(
        self, before: int, since: str | None, until: str | None
    ) -> Iterator[dict[str, str | int | None]]:
        """Page backwards from the export event, releasing the lock between batches."""
        clauses = ["id < ?"]
        bounds = []
        if since:
            clauses.append("at >= ?")
            bounds.append(since)
        if until:
            # Timestamps are UTC ISO strings. Include the entire last calendar day.
            clauses.append("at < ?")
            bounds.append(until + "T24")
        where = " AND ".join(clauses)
        while True:
            with self.lock:
                rows = self.db.execute(
                    f"SELECT id, at, action, incident_id, approver, detail_json FROM audit_log "
                    f"WHERE {where} ORDER BY id DESC LIMIT 200",
                    (before, *bounds),
                ).fetchall()
            if not rows:
                return
            for row in rows:
                detail = json.loads(row["detail_json"])
                principal = detail.get("principal")
                verified = detail.get("actor_verified")
                yield {
                    "id": row["id"],
                    "at": row["at"],
                    "action": row["action"],
                    "incident_id": row["incident_id"],
                    "approver": row["approver"],
                    "principal": principal if isinstance(principal, str) else None,
                    "actor_verified": verified if isinstance(verified, bool) else None,
                }
            before = rows[-1]["id"]

    def audit_entries(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        action: str | None = None,
        incident_id: str | None = None,
        approver: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Audit entries, newest first, with the number that match the filters.

        Each entry is the recorded detail plus `id`, `at`, `action` and, when known,
        `client_ip` and `request_id`.
        """
        filters = {"action": action, "incident_id": incident_id, "approver": approver}
        active = {column: value for column, value in filters.items() if value is not None}
        where = " AND ".join(f"{column} = ?" for column in active) or "1 = 1"
        with self.lock:
            total = self.db.execute(
                f"SELECT COUNT(*) FROM audit_log WHERE {where}", tuple(active.values())
            ).fetchone()[0]
            rows = self.db.execute(
                f"SELECT * FROM audit_log WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?",
                (*active.values(), limit, offset),
            ).fetchall()
        entries = []
        for row in rows:
            entry = json.loads(row["detail_json"] or "{}")
            entry.update(id=row["id"], at=row["at"], action=row["action"])
            for column in ("client_ip", "request_id"):
                if row[column] is not None:
                    entry[column] = row[column]
            entries.append(entry)
        return entries, total

    def prune_audit(self, *, older_than_days: int) -> int:
        """Delete audit entries recorded more than `older_than_days` ago; returns how many."""
        cutoff = (datetime.now(UTC) - timedelta(days=older_than_days)).isoformat()
        with self.lock:
            removed = self.db.execute("DELETE FROM audit_log WHERE at < ?", (cutoff,)).rowcount
            self.db.commit()
        return int(removed)

    def erase_audit_identity(self, name: str) -> int:
        """Drop the client address from every audit entry a principal made or was approver of.

        The entries themselves stay: the record of what happened is not personal data, the
        address it was done from is. Names match case-insensitively, as principal names do.
        """
        with self.lock:
            erased = self.db.execute(
                "UPDATE audit_log SET client_ip = NULL WHERE client_ip IS NOT NULL AND ("
                "json_extract(detail_json, '$.principal') = ?1 COLLATE NOCASE"
                " OR approver = ?1 COLLATE NOCASE)",
                (name,),
            ).rowcount
            self.db.commit()
        return int(erased)

    def incident_status_counts(self) -> dict[str, int]:
        """Number of incidents in each status."""
        with self.lock:
            rows = self.db.execute(
                "SELECT status, COUNT(*) AS n FROM incidents GROUP BY status"
            ).fetchall()
        return {row["status"]: row["n"] for row in rows}

    def event_counts(self, kinds: Collection[str]) -> dict[str, int]:
        """Number of timeline events of each of the given kinds, across all incidents."""
        marks = ",".join("?" * len(kinds))
        with self.lock:
            rows = self.db.execute(
                f"SELECT kind, COUNT(*) AS n FROM events WHERE kind IN ({marks}) GROUP BY kind",
                tuple(kinds),
            ).fetchall()
        return {row["kind"]: row["n"] for row in rows}

    def resolved_durations(self) -> list[float]:
        """Get durations (in seconds) for all resolved incidents."""
        with self.lock:
            rows = self.db.execute(
                "SELECT first_seen, resolved_at FROM incidents "
                "WHERE resolved_at IS NOT NULL"
            ).fetchall()
            durations = []
            for row in rows:
                start = datetime.fromisoformat(row["first_seen"])
                end = datetime.fromisoformat(row["resolved_at"])
                durations.append(max(0.0, (end - start).total_seconds()))
            return durations

    def close(self) -> None:
        """Close the database connection, checkpointing the WAL into the main file."""
        with self.lock:
            self.db.close()


def backup_database(source: str, dest: str) -> str:
    """Write a consistent copy of a live database using SQLite's online backup API.

    Unlike copying the file, this is safe while the control plane is writing and
    includes uncheckpointed WAL content. The copy is integrity-checked before returning.

    Raises:
        FileNotFoundError: the source database does not exist.
        FileExistsError: the destination already exists (it is never overwritten).
        sqlite3.Error: the copy failed or did not pass the integrity check.
    """
    if not Path(source).is_file():
        raise FileNotFoundError(f"database not found: {source}")
    if Path(dest).exists():
        raise FileExistsError(f"refusing to overwrite existing file: {dest}")
    Path(dest).parent.mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(source, timeout=BUSY_TIMEOUT_MS / 1000)
    try:
        copy = sqlite3.connect(dest)
        try:
            src.backup(copy)
            result = copy.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                raise sqlite3.DatabaseError(f"backup failed integrity check: {result}")
        except sqlite3.Error:
            copy.close()
            Path(dest).unlink(missing_ok=True)
            raise
        finally:
            copy.close()
    finally:
        src.close()
    return dest
