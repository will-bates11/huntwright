"""Operator triage: a status per alert and notes, kept in the case file.

Alert ids are derived from the analytic, the entity and the start time, so a status and
its notes survive running detect again. An alert that a new run no longer produces keeps
its rows here; they are reported as stale rather than deleted, because an operator's
notes are not Huntwright's to throw away.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import duckdb

from huntwright.files import ensure_case_name
from huntwright.redact import redact_text
from huntwright.store import CaseStore

STATUSES = ("new", "investigating", "escalated", "false_positive", "benign", "resolved")
OPEN_STATUSES = ("new", "investigating", "escalated")
NOTE_LIMIT = 2000
NOTES_PER_ALERT = 200
HISTORY_PER_ALERT = 500
AUTHOR_LIMIT = 64


class TriageError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None, microsecond=0)


def _stamp(when: datetime | None) -> str:
    """A stored time as text. Times are kept in UTC, and the Z says so, as event times do."""
    return when.strftime("%Y-%m-%dT%H:%M:%SZ") if when else ""


def _alert_exists(store: CaseStore, alert_id: str) -> bool:
    if not alert_id or len(alert_id) > 200:
        return False
    return store.execute("SELECT 1 FROM alerts WHERE alert_id = ?", [alert_id]).fetchone() is not None


def clean_author(author: str | None) -> str | None:
    """Who made a change, or None when nobody was named. The name is the caller's claim
    unless it comes from a signed-in operator."""
    if author is None:
        return None
    kept = "".join(ch for ch in author if ch.isprintable()).strip()
    if not kept:
        return None
    if len(kept) > AUTHOR_LIMIT:
        raise TriageError(f"an author name can be at most {AUTHOR_LIMIT} characters")
    return kept


def set_status(store: CaseStore, alert_id: str, status: str, author: str | None = None) -> dict[str, Any]:
    if status not in STATUSES:
        raise TriageError(f"status must be one of: {', '.join(STATUSES)}")
    if not _alert_exists(store, alert_id):
        raise TriageError("no alert with that id in this case")
    who = clean_author(author)
    when = _now()
    store.execute(
        """
        INSERT INTO alert_triage (alert_id, status, updated_at, updated_by) VALUES (?, ?, ?, ?)
        ON CONFLICT (alert_id) DO UPDATE
        SET status = excluded.status, updated_at = excluded.updated_at, updated_by = excluded.updated_by
        """,
        [alert_id, status, when, who],
    )
    store.execute(
        "INSERT INTO alert_triage_log (alert_id, status, changed_at, author) VALUES (?, ?, ?, ?)",
        [alert_id, status, when, who],
    )
    # The history is a record, not a queue: past the cap the oldest changes go first.
    store.execute(
        """
        DELETE FROM alert_triage_log WHERE alert_id = ? AND rowid NOT IN (
            SELECT rowid FROM alert_triage_log WHERE alert_id = ? ORDER BY changed_at DESC, rowid DESC LIMIT ?
        )
        """,
        [alert_id, alert_id, HISTORY_PER_ALERT],
    )
    return {"alert_id": alert_id, "status": status, "updated_at": _stamp(when), "updated_by": who or ""}


def history_for(store: CaseStore, alert_id: str) -> list[dict[str, Any]]:
    """An alert's status changes, oldest first."""
    rows = store.execute(
        "SELECT status, changed_at, author FROM alert_triage_log WHERE alert_id = ? ORDER BY changed_at, rowid",
        [alert_id],
    ).fetchall()
    return [{"status": row[0], "changed_at": _stamp(row[1]), "author": row[2] or ""} for row in rows]


def clean_note(text: str) -> str:
    """Trim a note, drop control characters other than line breaks and tabs, and redact secrets."""
    kept = "".join(ch for ch in text if ch in "\n\t" or (ch.isprintable() and ch != "\x7f"))
    kept = kept.strip()
    if not kept:
        raise TriageError("a note needs some text")
    if len(kept) > NOTE_LIMIT:
        raise TriageError(f"a note can be at most {NOTE_LIMIT} characters")
    # Notes follow the case's rule that secrets are redacted before storage (ADR 0005).
    return redact_text(kept).text


def add_note(store: CaseStore, alert_id: str, text: str, author: str | None = None) -> dict[str, Any]:
    if not _alert_exists(store, alert_id):
        raise TriageError("no alert with that id in this case")
    body = clean_note(text)
    who = clean_author(author)
    counted = store.execute("SELECT count(*) FROM alert_notes WHERE alert_id = ?", [alert_id]).fetchone()
    if counted is not None and int(counted[0]) >= NOTES_PER_ALERT:
        raise TriageError(f"an alert can hold at most {NOTES_PER_ALERT} notes")
    note_id = uuid.uuid4().hex
    created = _now()
    store.execute(
        "INSERT INTO alert_notes (note_id, alert_id, created_at, text, author) VALUES (?, ?, ?, ?, ?)",
        [note_id, alert_id, created, body, who],
    )
    return {
        "note_id": note_id,
        "alert_id": alert_id,
        "created_at": _stamp(created),
        "text": body,
        "author": who or "",
    }


def notes_for(store: CaseStore, alert_id: str) -> list[dict[str, Any]]:
    rows = store.execute(
        "SELECT note_id, created_at, text, author FROM alert_notes WHERE alert_id = ? ORDER BY created_at, note_id",
        [alert_id],
    ).fetchall()
    return [{"note_id": row[0], "created_at": _stamp(row[1]), "text": row[2], "author": row[3] or ""} for row in rows]


def status_counts(store: CaseStore) -> dict[str, int]:
    """Alerts in the case by status. Alerts nobody has triaged count as new."""
    counts = dict.fromkeys(STATUSES, 0)
    rows = store.execute(
        """
        SELECT coalesce(t.status, 'new'), count(*)
        FROM alerts a LEFT JOIN alert_triage t ON t.alert_id = a.alert_id
        GROUP BY 1
        """
    ).fetchall()
    for status, count in rows:
        if status in counts:
            counts[status] = int(count)
    return counts


def stale_count(store: CaseStore) -> int:
    """Triage rows whose alert the latest detect run did not produce."""
    row = store.execute(
        """
        SELECT count(*) FROM (
            SELECT alert_id FROM alert_triage UNION SELECT alert_id FROM alert_notes
            UNION SELECT alert_id FROM alert_triage_log
        ) kept
        WHERE alert_id NOT IN (SELECT alert_id FROM alerts)
        """
    ).fetchone()
    return 0 if row is None else int(row[0])


def list_cases(
    root: Path,
    current: str | None = None,
    current_store: CaseStore | None = None,
    *,
    open_stores: Mapping[str, CaseStore] | None = None,
) -> list[dict[str, Any]]:
    """Cases under a case folder with their alert counts.

    A case this process already has open is counted through its store: `current_store`
    for the case named `current`, and `open_stores` by case name. Others are opened
    read-only; one that cannot be opened, such as a case another process holds, is listed
    without counts.
    """
    held = dict(open_stores or {})
    if current is not None and current_store is not None:
        held[current] = current_store
    cases: list[dict[str, Any]] = []
    if not root.is_dir():
        return cases
    for directory in sorted(root.iterdir(), key=lambda item: item.name.lower()):
        path = directory / "case.duckdb"
        try:
            ensure_case_name(directory.name)
        except ValueError:
            continue
        if not path.is_file():
            continue
        stat = path.stat()
        item: dict[str, Any] = {
            "case": directory.name,
            "current": directory.name == current,
            "size_bytes": stat.st_size,
            "modified": datetime.fromtimestamp(stat.st_mtime, UTC).replace(tzinfo=None, microsecond=0).isoformat(),
        }
        if directory.name in held:
            item.update(_alert_counts(held[directory.name].con))
        else:
            item.update(_counts_read_only(path))
        cases.append(item)
    return cases


def _counts_read_only(path: Path) -> dict[str, Any]:
    try:
        con = duckdb.connect(str(path), read_only=True)
    except duckdb.Error:
        # Held by another process, or not a case file this DuckDB can read.
        return {"unavailable": True}
    try:
        return _alert_counts(con)
    except duckdb.Error:
        # A case made before triage existed has no triage table yet.
        try:
            row = con.execute("SELECT count(*) FROM alerts").fetchone()
        except duckdb.Error:
            return {"alerts": 0, "open_alerts": 0}
        total = 0 if row is None else int(row[0])
        return {"alerts": total, "open_alerts": total}
    finally:
        con.close()


def _alert_counts(con: duckdb.DuckDBPyConnection) -> dict[str, Any]:
    placeholders = ", ".join("?" for _ in OPEN_STATUSES)
    row = con.execute(
        f"""
        SELECT count(*), count(*) FILTER (WHERE coalesce(t.status, 'new') IN ({placeholders}))
        FROM alerts a LEFT JOIN alert_triage t ON t.alert_id = a.alert_id
        """,
        list(OPEN_STATUSES),
    ).fetchone()
    total, open_count = (0, 0) if row is None else (int(row[0]), int(row[1]))
    return {"alerts": total, "open_alerts": open_count}
