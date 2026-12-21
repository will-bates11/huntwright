"""DuckDB case store.

One file per case. events holds every normalized row. events_deduped collapses overlapping
exports without collapsing repeated requests inside the file that holds the most copies.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import duckdb

from huntwright.models import Event
from huntwright.netmatch import register as register_netmatch
from huntwright.schema import COLUMN_NAMES, create_events_sql


def _sanitize_row(row: tuple[object, ...]) -> tuple[object, ...]:
    return tuple(_sanitize_value(value) for value in row)


def _sanitize_value(value: object) -> object:
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    return value


_INSERT = (
    f"INSERT INTO events ({', '.join(COLUMN_NAMES)}) VALUES ({', '.join('?' for _ in COLUMN_NAMES)}) "
    "ON CONFLICT (event_id) DO NOTHING"
)

# Two exports of the same activity must count once, but one export can hold the same
# request twice in one second (an agent paging through a list, say), and those must both
# count. So for each content hash, plus the session or correlation id when there is one,
# keep every row from the single file that holds the most copies. Other files add
# nothing, so a second export does not inflate a count, and the same id from two files
# still becomes one row.
# Bump when _DEDUPE changes, so cases built by an earlier version rebuild their table.
_DEDUPE_VERSION = "2"
_DEDUPE = """
CREATE TABLE events_deduped AS
WITH keyed AS (
    SELECT *, coalesce(session_id, '') AS _dedupe_session, coalesce(src_file, '') AS _dedupe_file
    FROM events
),
file_counts AS (
    SELECT content_hash, _dedupe_session, _dedupe_file, count(*) AS n
    FROM keyed
    GROUP BY 1, 2, 3
),
best AS (
    SELECT content_hash, _dedupe_session, _dedupe_file
    FROM (
        SELECT
            content_hash,
            _dedupe_session,
            _dedupe_file,
            row_number() OVER (
                PARTITION BY content_hash, _dedupe_session
                ORDER BY n DESC, _dedupe_file ASC
            ) AS rn
        FROM file_counts
    )
    WHERE rn = 1
)
SELECT keyed.* EXCLUDE (_dedupe_session, _dedupe_file)
FROM keyed
JOIN best
  ON keyed.content_hash = best.content_hash
 AND keyed._dedupe_session = best._dedupe_session
 AND keyed._dedupe_file = best._dedupe_file
"""


class CaseStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        # A case is only ever its own file. With external access off, DuckDB itself refuses
        # to read or write any other file, to attach another database and to fetch or load
        # an extension, whatever a query asks for, and the setting cannot be turned back on
        # while the database is open. The hunt's own statement check is not relied on for
        # this: a file can be read with no function at all (SELECT * FROM 'file.csv').
        self.con = duckdb.connect(str(path), config={"enable_external_access": False})
        register_netmatch(self.con)
        self._init()

    def close(self) -> None:
        self.con.close()

    def __enter__(self) -> CaseStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _init(self) -> None:
        self.con.execute(create_events_sql())
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS case_meta (
                key VARCHAR PRIMARY KEY,
                value VARCHAR
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id VARCHAR PRIMARY KEY,
                analytic_id VARCHAR,
                title VARCHAR,
                severity VARCHAR,
                event_time TIMESTAMP,
                end_time TIMESTAMP,
                description VARCHAR,
                tactics VARCHAR,
                techniques VARCHAR,
                entities VARCHAR,
                evidence_count BIGINT,
                evidence_ids VARCHAR,
                source VARCHAR
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS chains (
                chain_id VARCHAR PRIMARY KEY,
                title VARCHAR,
                event_time TIMESTAMP,
                end_time TIMESTAMP,
                score DOUBLE,
                tactics VARCHAR,
                techniques VARCHAR,
                summary VARCHAR,
                entities VARCHAR,
                timeline VARCHAR
            )
            """
        )
        # Operator triage. Kept apart from alerts, which detect clears and writes again.
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_triage (
                alert_id VARCHAR PRIMARY KEY,
                status VARCHAR,
                updated_at TIMESTAMP
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_notes (
                note_id VARCHAR PRIMARY KEY,
                alert_id VARCHAR,
                created_at TIMESTAMP,
                text VARCHAR
            )
            """
        )
        # Every status change, with who made it. alert_triage keeps only the latest.
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_triage_log (
                alert_id VARCHAR,
                status VARCHAR,
                changed_at TIMESTAMP,
                author VARCHAR
            )
            """
        )
        # Cases made before authors were recorded get the columns; their rows have none.
        self.con.execute("ALTER TABLE alert_triage ADD COLUMN IF NOT EXISTS updated_by VARCHAR")
        self.con.execute("ALTER TABLE alert_notes ADD COLUMN IF NOT EXISTS author VARCHAR")
        # Snapshots are not events. They are replaced per source file on ingest.
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_principals (
                object_id VARCHAR PRIMARY KEY,
                display_name VARCHAR,
                user_principal_name VARCHAR,
                object_type VARCHAR,
                privileged BOOLEAN,
                snapshot_time TIMESTAMP,
                src_file VARCHAR
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_roles (
                object_id VARCHAR PRIMARY KEY,
                display_name VARCHAR,
                privileged BOOLEAN,
                member_ids VARCHAR,
                snapshot_time TIMESTAMP,
                src_file VARCHAR
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_applications (
                object_id VARCHAR PRIMARY KEY,
                display_name VARCHAR,
                app_id VARCHAR,
                snapshot_time TIMESTAMP,
                src_file VARCHAR
            )
            """
        )
        # List columns hold JSON arrays of ids or names, each capped at 200 items.
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_ca_policies (
                object_id VARCHAR PRIMARY KEY,
                display_name VARCHAR,
                state VARCHAR,
                include_users VARCHAR,
                exclude_users VARCHAR,
                include_groups VARCHAR,
                exclude_groups VARCHAR,
                include_roles VARCHAR,
                exclude_roles VARCHAR,
                include_applications VARCHAR,
                exclude_applications VARCHAR,
                client_app_types VARCHAR,
                include_locations VARCHAR,
                exclude_locations VARCHAR,
                grant_operator VARCHAR,
                grant_controls VARCHAR,
                session_controls VARCHAR,
                modified_time TIMESTAMP,
                snapshot_time TIMESTAMP,
                src_file VARCHAR
            )
            """
        )
        self.con.execute(
            """
            CREATE TABLE IF NOT EXISTS inventory_resources (
                object_id VARCHAR PRIMARY KEY,
                name VARCHAR,
                resource_type VARCHAR,
                kind VARCHAR,
                location VARCHAR,
                resource_group VARCHAR,
                subscription_id VARCHAR,
                tenant_id VARCHAR,
                sku VARCHAR,
                identity_type VARCHAR,
                identity_principal_ids VARCHAR,
                managed_by VARCHAR,
                snapshot_time TIMESTAMP,
                src_file VARCHAR
            )
            """
        )

    def insert_events(self, events: Iterable[Event], batch_size: int = 20_000) -> int:
        return self.insert_rows((event.as_tuple() for event in events), batch_size)

    def insert_rows(self, rows: Iterable[tuple[object, ...]], batch_size: int = 20_000) -> int:
        """Insert rows in COLUMN_NAMES order. Returns how many were new.

        Each merge statement has a fixed cost, so larger batches load faster; 20,000 rows
        keeps the Python-side batch to a few tens of megabytes.
        """
        self._ensure_stage()
        batch: list[tuple[object, ...]] = []
        written = 0
        for row in rows:
            batch.append(row)
            if len(batch) >= batch_size:
                written += self._insert_batch(batch)
                batch.clear()
        if batch:
            written += self._insert_batch(batch)
        return written

    def _ensure_stage(self) -> None:
        self.con.execute("CREATE TEMP TABLE IF NOT EXISTS _tw_event_stage AS SELECT * FROM events WHERE false")

    def _event_count(self) -> int:
        row = self.con.execute("SELECT count(*) FROM events").fetchone()
        return 0 if row is None else int(row[0])

    def _insert_batch(self, batch: list[tuple[object, ...]]) -> int:
        """Load a batch through the appender, then merge with a fixed statement.

        The merge SQL names only columns from the schema constant. Row values are bound
        by the appender, never interpolated. A batch that DuckDB cannot encode (for
        example a lone surrogate) is sanitized and retried, then falls back to
        executemany if the appender still rejects it.
        """
        before = self._event_count()
        try:
            self._stage_and_merge(batch)
        except (duckdb.Error, UnicodeError):
            safe = [_sanitize_row(row) for row in batch]
            try:
                self._stage_and_merge(safe)
            except (duckdb.Error, UnicodeError):
                self.con.executemany(_INSERT, safe)
        return self._event_count() - before

    def _stage_and_merge(self, batch: Sequence[tuple[object, ...]]) -> None:
        self.con.execute("DELETE FROM _tw_event_stage")
        appender = self.con.appender("_tw_event_stage")
        appender.append_rows(list(batch))
        appender.flush()
        columns = ", ".join(COLUMN_NAMES)
        self.con.execute(
            f"INSERT INTO events ({columns}) SELECT {columns} FROM _tw_event_stage ON CONFLICT (event_id) DO NOTHING"
        )

    def delete_source(self, src_file: str) -> None:
        self.con.execute("DELETE FROM events WHERE src_file = ?", [src_file])

    def meta_get(self, key: str) -> str | None:
        row = self.con.execute("SELECT value FROM case_meta WHERE key = ?", [key]).fetchone()
        return None if row is None else str(row[0])

    def meta_set(self, key: str, value: str) -> None:
        self.con.execute(
            """
            INSERT INTO case_meta (key, value) VALUES (?, ?)
            ON CONFLICT (key) DO UPDATE SET value = excluded.value
            """,
            [key, value],
        )

    def rebuild_deduped(self, force: bool = False) -> int:
        counted = self.con.execute("SELECT count(*) FROM events").fetchone()
        count = 0 if counted is None else int(counted[0])
        stamp = f"{_DEDUPE_VERSION}:{count}"
        if not force and self.meta_get("dedupe_count") == stamp:
            exists = self.con.execute(
                "SELECT count(*) FROM information_schema.tables WHERE table_name = 'events_deduped'"
            ).fetchone()
            if exists and int(exists[0]) > 0:
                return count
        self.con.execute("DROP TABLE IF EXISTS events_deduped")
        self.con.execute(_DEDUPE)
        for column in (
            "event_time",
            "source_ip",
            "user_name",
            "log_service",
            "event_category",
            "content_hash",
        ):
            self.con.execute(f"CREATE INDEX IF NOT EXISTS idx_deduped_{column} ON events_deduped ({column})")
        self.meta_set("dedupe_count", stamp)
        return count

    def clear_findings(self) -> None:
        self.con.execute("DELETE FROM alerts")
        self.con.execute("DELETE FROM chains")

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> duckdb.DuckDBPyConnection:
        return self.con.execute(sql, params or [])
