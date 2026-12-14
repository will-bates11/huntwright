"""The events behind an alert, as short redacted lines an analyst can read without a query.

Sigma rules and single-event analytics record the ids of the events they matched, and
those events are shown as ``matched``. Volume and sequence analytics count many events
and record no ids, so for them the lines are the alert's own window: events from the
alert's first to last time that share every kind of user, address, host, session or
token the alert names. Those are shown as ``window`` so nobody reads them as the exact
events a rule matched.

Values are redacted at ingest. They are redacted again here, because these lines leave
the case in reports and exports. Command lines get password arguments (``-p X``,
``net use ... X /user:``) masked again, which also covers cases built before ingest
masked them.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import PurePath
from typing import Any

from tracewright.redact import redact_command_line, redact_text, redact_url
from tracewright.store import CaseStore

EVIDENCE_LIMIT = 5
# Values of one entity kind used in a window lookup; alerts can name many addresses.
_MAX_VALUES = 20
_MAX_TEXT = 300
_FIELDS = (
    ("event_time", "time"),
    ("event_action", "action"),
    ("event_outcome", "outcome"),
    ("user_name", "user"),
    ("source_ip", "source_ip"),
    ("host_name", "host"),
    ("target_user_name", "target_user"),
    ("target_resource", "target"),
    ("process_name", "process"),
    ("process_command_line", "command_line"),
    ("parent_process_name", "parent_process"),
    ("url_path", "url_path"),
    ("http_status", "http_status"),
    ("event_dataset", "dataset"),
    ("src_file", "file"),
    ("src_line", "line"),
)
_COLUMNS = ", ".join(column for column, _ in _FIELDS)
# Entity kinds that select window events, and the column each one matches.
_ENTITY_COLUMNS = {
    "ip": "source_ip",
    "host": "lower(host_name)",
    "session": "session_id",
    "token": "token_hash",
}


def alert_evidence(
    store: CaseStore,
    *,
    evidence_ids: list[str],
    entities: list[dict[str, Any]],
    start: datetime | None,
    end: datetime | None,
    evidence_count: int = 0,
    limit: int = EVIDENCE_LIMIT,
) -> dict[str, Any]:
    """Up to ``limit`` evidence lines for one alert, how they were chosen, and how many
    events there were in all."""
    limit = max(2, min(limit, 50))
    ids = [str(item) for item in evidence_ids if isinstance(item, str) and item][:50]
    if ids:
        placeholders = ", ".join("?" for _ in ids)
        rows = store.execute(
            f"SELECT {_COLUMNS} FROM events WHERE event_id IN ({placeholders}) ORDER BY event_time, src_line LIMIT ?",
            [*ids, limit],
        ).fetchall()
        if rows:
            total = max(int(evidence_count or 0), len(rows))
            return {"kind": "matched", "total": total, "events": [_line(row) for row in rows]}
    where, params = _window_filter(entities, start, end)
    if where is None:
        return {"kind": "none", "total": 0, "events": []}
    counted = store.execute(f"SELECT count(*) FROM events_deduped WHERE {where}", params).fetchone()
    total = 0 if counted is None else int(counted[0])
    if total == 0:
        return {"kind": "none", "total": 0, "events": []}
    order = "event_time, src_file, src_line"
    rows = store.execute(
        f"SELECT {_COLUMNS} FROM events_deduped WHERE {where} ORDER BY {order} LIMIT ?",
        [*params, limit if total <= limit else limit - 1],
    ).fetchall()
    if total > limit:
        # A window often opens with routine reads and ends on the change that raised the
        # alert, so show its last event as well as its first ones.
        last = store.execute(
            f"SELECT {_COLUMNS} FROM events_deduped WHERE {where} "
            "ORDER BY event_time DESC, src_file DESC, src_line DESC LIMIT 1",
            params,
        ).fetchall()
        rows.extend(last)
    return {"kind": "window", "total": total, "events": [_line(row) for row in rows]}


def evidence_for_row(store: CaseStore, row: dict[str, Any], limit: int = EVIDENCE_LIMIT) -> dict[str, Any]:
    """Evidence for an alert row as read from the alerts table."""
    return alert_evidence(
        store,
        evidence_ids=_json_list(row.get("evidence_ids")),
        entities=[item for item in _json_list(row.get("entities")) if isinstance(item, dict)],
        start=row.get("event_time") if isinstance(row.get("event_time"), datetime) else None,
        end=row.get("end_time") if isinstance(row.get("end_time"), datetime) else None,
        evidence_count=int(row.get("evidence_count") or 0),
        limit=limit,
    )


def _window_filter(
    entities: list[dict[str, Any]], start: datetime | None, end: datetime | None
) -> tuple[str | None, list[Any]]:
    if start is None:
        return None, []
    values: dict[str, list[str]] = {}
    for entity in entities:
        kind = str(entity.get("type") or "")
        value = str(entity.get("value") or "").strip()
        if not value or (kind not in _ENTITY_COLUMNS and kind != "user"):
            continue
        bucket = values.setdefault(kind, [])
        if value not in bucket and len(bucket) < _MAX_VALUES:
            bucket.append(value)
    if not values:
        return None, []
    clauses = ["event_time BETWEEN ? AND ?"]
    params: list[Any] = [start, end if end is not None and end >= start else start]
    for kind, items in sorted(values.items()):
        marks = ", ".join("?" for _ in items)
        if kind == "user":
            lowered = [item.lower() for item in items]
            # A Windows account reads DOMAIN\name where a cloud alert names only the user.
            clauses.append(f"(lower(user_name) IN ({marks}) OR lower(split_part(user_name, '\\', -1)) IN ({marks}))")
            params.extend(lowered)
            params.extend(lowered)
        elif kind == "host":
            clauses.append(f"{_ENTITY_COLUMNS[kind]} IN ({marks})")
            params.extend(item.lower() for item in items)
        else:
            clauses.append(f"{_ENTITY_COLUMNS[kind]} IN ({marks})")
            params.extend(items)
    return " AND ".join(clauses), params


def _line(row: tuple[Any, ...]) -> dict[str, Any]:
    line: dict[str, Any] = {}
    for (column, key), value in zip(_FIELDS, row, strict=True):
        if value is None or value == "":
            continue
        if isinstance(value, datetime):
            line[key] = value.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        elif column == "src_file":
            # The file name says where to look; the folder path stays on the analyst's disk.
            line[key] = redact_text(PurePath(str(value)).name).text[:_MAX_TEXT]
        elif key == "command_line":
            line[key] = redact_command_line(str(value)).text[:_MAX_TEXT]
        elif key == "url_path":
            line[key] = redact_url(str(value)).text[:_MAX_TEXT]
        elif isinstance(value, str):
            line[key] = redact_text(value).text[:_MAX_TEXT]
        else:
            line[key] = value
    return line


def _json_list(value: object) -> list[Any]:
    if isinstance(value, list):
        return value
    if not value:
        return []
    try:
        loaded = json.loads(str(value))
    except json.JSONDecodeError:
        return []
    return loaded if isinstance(loaded, list) else []


def format_line(line: dict[str, Any]) -> str:
    """One evidence line as plain text, for Markdown and the command line."""
    parts = [str(line.get("time", ""))]
    for key in ("host", "user", "source_ip", "action", "outcome", "target", "target_user", "url_path"):
        if key in line:
            parts.append(f"{key}={line[key]}")
    if "command_line" in line:
        parts.append(f"command={line['command_line']}")
    elif "process" in line:
        parts.append(f"process={line['process']}")
    if "file" in line:
        where = f"{line['file']}:{line['line']}" if "line" in line else str(line["file"])
        parts.append(f"from {where}")
    text = " ".join(part for part in parts if part)
    # A command line can span lines; keep each evidence line on one.
    return " ".join(text.split())
