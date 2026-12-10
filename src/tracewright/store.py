"""DuckDB case store.

One file per case. events holds every normalized row. events_deduped keeps one row per
content hash so overlapping Sentinel and Elastic exports do not double-count detections.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import duckdb

from tracewright.models import Event
from tracewright.schema import COLUMN_NAMES, create_events_sql

_INSERT = (
    f"INSERT INTO events ({', '.join(COLUMN_NAMES)}) VALUES ({', '.join('?' for _ in COLUMN_NAMES)}) "
    "ON CONFLICT (event_id) DO NOTHING"
)

_DEDUPE = """
CREATE TABLE events_deduped AS
SELECT * EXCLUDE (_dedupe_rn) FROM (
    SELECT *, row_number() OVER (PARTITION BY content_hash ORDER BY event_id) AS _dedupe_rn
    FROM events
) WHERE _dedupe_rn = 1
"""


class CaseStore:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.con = duckdb.connect(str(path))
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

    def insert_events(self, events: Iterable[Event], batch_size: int = 4000) -> int:
        batch: list[tuple[object, ...]] = []
        written = 0
        for event in events:
            batch.append(event.as_tuple())
            if len(batch) >= batch_size:
                self.con.executemany(_INSERT, batch)
                written += len(batch)
                batch.clear()
        if batch:
            self.con.executemany(_INSERT, batch)
            written += len(batch)
        return written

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
        if not force and self.meta_get("dedupe_count") == str(count):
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
        self.meta_set("dedupe_count", str(count))
        return count

    def clear_findings(self) -> None:
        self.con.execute("DELETE FROM alerts")
        self.con.execute("DELETE FROM chains")

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> duckdb.DuckDBPyConnection:
        return self.con.execute(sql, params or [])
