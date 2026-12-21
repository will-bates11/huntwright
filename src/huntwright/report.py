"""JSON and Markdown case reports. Every string is redacted again on the way out."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from huntwright.evidence import evidence_for_row, format_line
from huntwright.redact import redact_text
from huntwright.store import CaseStore
from huntwright.triage import OPEN_STATUSES, STATUSES

DEFAULT_CHAIN_LIMIT = 50
DEFAULT_ALERT_LIMIT = 200
_MAX_PAGE = 500
_MAX_OFFSET = 10_000_000


def build_report(
    store: CaseStore,
    *,
    full: bool = False,
    chain_limit: int | None = None,
    alert_limit: int | None = None,
) -> dict[str, Any]:
    """Build a case report.

    The default report keeps the highest-scoring chains and the earliest alerts.
    ``full`` writes every row. Scoring passes ``full`` so a page size cannot hide a match.
    """
    store.rebuild_deduped()
    if full:
        chain_limit = None
        alert_limit = None
    else:
        if chain_limit is None:
            chain_limit = DEFAULT_CHAIN_LIMIT
        if alert_limit is None:
            alert_limit = DEFAULT_ALERT_LIMIT
    counts = case_counts(store)
    chains, chain_total = list_chains(store, limit=chain_limit, offset=0, include_timeline=True)
    alerts, alert_total = list_alerts(store, limit=alert_limit, offset=0, evidence=True)
    truncated = chain_total > len(chains) or alert_total > len(alerts)
    report = {
        "generator": "huntwright",
        **counts,
        "ingest": load_ingest(store),
        "tuning": load_tuning_report(store),
        "attack_chains": chains,
        "alert_list": alerts,
        "chains_shown": len(chains),
        "alerts_shown": len(alerts),
        "report_truncated": truncated,
    }
    return _redact(report)


def case_counts(store: CaseStore) -> dict[str, Any]:
    counts = store.execute(
        """
        SELECT
            (SELECT count(*) FROM events),
            (SELECT count(*) FROM events_deduped),
            (SELECT count(*) FROM alerts),
            (SELECT count(*) FROM chains),
            (SELECT min(event_time) FROM events),
            (SELECT max(event_time) FROM events)
        """
    ).fetchone()
    assert counts is not None
    return {
        "events": counts[0],
        "deduped_events": counts[1],
        "alerts": counts[2],
        "chains": counts[3],
        "first_event": _iso(counts[4]),
        "last_event": _iso(counts[5]),
    }


def list_chains(
    store: CaseStore,
    *,
    limit: int | None,
    offset: int = 0,
    include_timeline: bool = False,
) -> tuple[list[dict[str, Any]], int]:
    total = _count(store, "chains")
    limit, offset = _clamp_page(limit, offset)
    columns = "chain_id, title, event_time, end_time, score, tactics, techniques, summary, entities"
    if include_timeline:
        columns += ", timeline"
    sql = f"SELECT {columns} FROM chains ORDER BY score DESC, event_time, chain_id"
    params: list[Any] = []
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params = [limit, offset]
    chains: list[dict[str, Any]] = []
    for row in store.execute(sql, params).fetchall():
        item = {
            "chain_id": row[0],
            "title": row[1],
            "start": _iso(row[2]),
            "end": _iso(row[3]),
            "score": row[4],
            "tactics": _split(row[5]),
            "techniques": _split(row[6]),
            "summary": row[7],
            "entities": _load(row[8]),
        }
        if include_timeline:
            item["timeline"] = _load(row[9])
        chains.append(item)
    redacted = _redact(chains)
    assert isinstance(redacted, list)
    return redacted, total


def chain_by_id(store: CaseStore, chain_id: str) -> dict[str, Any] | None:
    if not chain_id or len(chain_id) > 200:
        return None
    row = store.execute(
        """
        SELECT chain_id, title, event_time, end_time, score, tactics, techniques,
               summary, entities, timeline
        FROM chains
        WHERE chain_id = ?
        """,
        [chain_id],
    ).fetchone()
    if row is None:
        return None
    item = {
        "chain_id": row[0],
        "title": row[1],
        "start": _iso(row[2]),
        "end": _iso(row[3]),
        "score": row[4],
        "tactics": _split(row[5]),
        "techniques": _split(row[6]),
        "summary": row[7],
        "entities": _load(row[8]),
        "timeline": _load(row[9]),
    }
    redacted = _redact(item)
    assert isinstance(redacted, dict)
    return redacted


_ALERT_COLUMNS = """
    a.alert_id, a.analytic_id, a.title, a.severity, a.event_time, a.end_time, a.description,
    a.tactics, a.techniques, a.entities, a.evidence_count, a.source, a.evidence_ids,
    coalesce(t.status, 'new'), t.updated_by, t.updated_at
"""
_ALERT_FROM = "alerts a LEFT JOIN alert_triage t ON t.alert_id = a.alert_id"


def _status_filter(status: str | None) -> tuple[str, list[Any]]:
    """A WHERE clause for a triage status, "open" for the statuses still being worked."""
    if not status:
        return "", []
    if status == "open":
        return f" WHERE coalesce(t.status, 'new') IN ({', '.join('?' for _ in OPEN_STATUSES)})", list(OPEN_STATUSES)
    if status not in STATUSES:
        raise ValueError(f"status must be open or one of: {', '.join(STATUSES)}")
    return " WHERE coalesce(t.status, 'new') = ?", [status]


ALERT_SEVERITIES = ("critical", "high", "medium", "low", "info")
SEARCH_LIMIT = 200
_SEVERITY_RANK = (
    "CASE lower(a.severity) "
    + " ".join(f"WHEN '{name}' THEN {rank}" for rank, name in enumerate(ALERT_SEVERITIES))
    + f" ELSE {len(ALERT_SEVERITIES)} END"
)
# Fixed ORDER BY text for each sort a caller may name; nothing from a request reaches the SQL.
ALERT_SORTS = {
    "time": "a.event_time, a.severity, a.alert_id",
    "newest": "a.event_time DESC, a.severity, a.alert_id",
    "severity": f"{_SEVERITY_RANK}, a.event_time, a.alert_id",
}
_SEARCHED = ("a.title", "a.analytic_id", "a.description", "a.entities", "a.techniques")


def _alert_filter(status: str | None, severity: str | None, search: str | None) -> tuple[str, list[Any]]:
    """The WHERE clause for the alert list. Values are bound, never placed in the SQL."""
    clause, params = _status_filter(status)
    parts = [clause.removeprefix(" WHERE ")] if clause else []
    if severity:
        if severity not in ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of: {', '.join(ALERT_SEVERITIES)}")
        parts.append("lower(a.severity) = ?")
        params.append(severity)
    text = (search or "").strip().lower()
    if text:
        if len(text) > SEARCH_LIMIT:
            raise ValueError(f"search can be at most {SEARCH_LIMIT} characters")
        # contains() takes the text as it is, so % and _ in a search have no special meaning.
        parts.append("(" + " OR ".join(f"contains(lower(coalesce({column}, '')), ?)" for column in _SEARCHED) + ")")
        params.extend(text for _ in _SEARCHED)
    return (" WHERE " + " AND ".join(parts) if parts else ""), params


def list_alerts(
    store: CaseStore,
    *,
    limit: int | None,
    offset: int = 0,
    evidence: bool = False,
    status: str | None = None,
    severity: str | None = None,
    search: str | None = None,
    sort: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """A page of alerts, filtered and sorted across the whole case.

    ``status`` is a triage status or "open", ``severity`` one severity, ``search`` text
    looked for in the title, analytic, description, entities and techniques, and ``sort``
    one of ALERT_SORTS. ``evidence`` adds the events behind each alert.
    """
    order = ALERT_SORTS.get(sort or "time")
    if order is None:
        raise ValueError(f"sort must be one of: {', '.join(ALERT_SORTS)}")
    where, params = _alert_filter(status, severity, search)
    counted = store.execute(f"SELECT count(*) FROM {_ALERT_FROM}{where}", params).fetchone()
    total = 0 if counted is None else int(counted[0])
    limit, offset = _clamp_page(limit, offset)
    sql = f"SELECT {_ALERT_COLUMNS} FROM {_ALERT_FROM}{where} ORDER BY {order}"
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        params = [*params, limit, offset]
    if evidence:
        store.rebuild_deduped()
    alerts = [_alert_item(store, row, evidence) for row in store.execute(sql, params).fetchall()]
    redacted = _redact(alerts)
    assert isinstance(redacted, list)
    return redacted, total


def alert_by_id(store: CaseStore, alert_id: str, *, evidence: bool = True) -> dict[str, Any] | None:
    """One alert by id, with the events behind it unless ``evidence`` is off."""
    if not alert_id or len(alert_id) > 200:
        return None
    if evidence:
        store.rebuild_deduped()
    row = store.execute(f"SELECT {_ALERT_COLUMNS} FROM {_ALERT_FROM} WHERE a.alert_id = ?", [alert_id]).fetchone()
    if row is None:
        return None
    redacted = _redact(_alert_item(store, row, evidence))
    assert isinstance(redacted, dict)
    return redacted


def _alert_item(store: CaseStore, row: tuple[Any, ...], evidence: bool) -> dict[str, Any]:
    item: dict[str, Any] = {
        "alert_id": row[0],
        "analytic_id": row[1],
        "title": row[2],
        "severity": row[3],
        "start": _iso(row[4]),
        "end": _iso(row[5]),
        "description": row[6],
        "tactics": _split(row[7]),
        "techniques": _split(row[8]),
        "entities": _load(row[9]),
        "evidence_count": row[10],
        "source": row[11],
        "status": row[13],
        # Who last set the status and when; both empty for an alert nobody has triaged.
        "status_by": row[14] or "",
        "status_at": _iso(row[15]) if row[15] else "",
    }
    if evidence:
        item["evidence"] = evidence_for_row(
            store,
            {
                "event_time": row[4],
                "end_time": row[5],
                "entities": row[9],
                "evidence_ids": row[12],
                "evidence_count": row[10],
            },
        )
    return item


_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
_SEVERITY_SCORE = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def build_navigator_layer(store: CaseStore, name: str) -> dict[str, Any]:
    """An ATT&CK Navigator layer of the techniques this case's alerts map to.

    Each technique is scored by its highest alert severity (1 low to 4 critical), so one
    critical alert stands out over many low ones. Only technique ids, analytic ids, counts
    and severities are written: no entities, addresses or evidence leave the case.
    """
    found: dict[str, dict[str, Any]] = {}
    rows = store.execute("SELECT analytic_id, severity, techniques FROM alerts").fetchall()
    for analytic, severity, techniques in rows:
        score = _SEVERITY_SCORE.get(str(severity or "").lower(), 1)
        for raw in _split(techniques):
            technique = raw.strip().upper()
            if not _TECHNIQUE.fullmatch(technique):
                continue
            entry = found.setdefault(technique, {"score": 0, "alerts": 0, "analytics": set()})
            entry["score"] = max(entry["score"], score)
            entry["alerts"] += 1
            entry["analytics"].add(str(analytic))
    names = {value: key for key, value in _SEVERITY_SCORE.items()}
    # Navigator only shows a sub-technique when its parent is expanded.
    parents = {technique.split(".")[0] for technique in found if "." in technique}
    techniques_out: list[dict[str, Any]] = []
    for technique in sorted(found.keys() | parents):
        item: dict[str, Any] = {"techniqueID": technique, "enabled": True}
        if technique in parents:
            item["showSubtechniques"] = True
        seen = found.get(technique)
        if seen is not None:
            item["score"] = seen["score"]
            item["comment"] = ", ".join(sorted(seen["analytics"]))[:1000]
            item["metadata"] = [
                {"name": "alerts", "value": str(seen["alerts"])},
                {"name": "highest severity", "value": names[seen["score"]]},
            ]
        techniques_out.append(item)
    layer = {
        "name": name[:200],
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques seen in Huntwright alerts, scored by highest severity (1 low to 4 critical).",
        "sorting": 3,
        "hideDisabled": False,
        "techniques": techniques_out,
        "gradient": {"colors": ["#ffe766ff", "#ff6666ff"], "minValue": 1, "maxValue": 4},
        "legendItems": [
            {"label": label, "color": color}
            for label, color in (
                ("low", "#ffe766ff"),
                ("medium", "#ffc266ff"),
                ("high", "#ff9466ff"),
                ("critical", "#ff6666ff"),
            )
        ],
    }
    redacted = _redact(layer)
    assert isinstance(redacted, dict)
    return redacted


def _clamp_page(limit: int | None, offset: int) -> tuple[int | None, int]:
    if limit is None:
        return None, 0
    if limit < 1:
        limit = 1
    if limit > _MAX_PAGE:
        limit = _MAX_PAGE
    if offset < 0:
        offset = 0
    if offset > _MAX_OFFSET:
        offset = _MAX_OFFSET
    return limit, offset


def _count(store: CaseStore, table: str) -> int:
    if table not in {"chains", "alerts"}:
        raise ValueError("unsupported table")
    row = store.execute(f"SELECT count(*) FROM {table}").fetchone()
    return 0 if row is None else int(row[0])


def load_ingest(store: CaseStore) -> dict[str, Any]:
    ingest_raw = store.meta_get("ingest_report")
    try:
        ingest = json.loads(ingest_raw) if ingest_raw else {}
    except json.JSONDecodeError:
        return {}
    return ingest if isinstance(ingest, dict) else {}


def load_tuning_report(store: CaseStore) -> dict[str, Any]:
    """What the tuning file used by the last detect run allowed or changed; empty without one."""
    raw = store.meta_get("tuning_report")
    try:
        tuning = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {}
    return tuning if isinstance(tuning, dict) else {}


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Huntwright case report",
        "",
        f"- Events: {report['events']} ({report['deduped_events']} after duplicate-export collapse)",
        f"- Alerts: {report['alerts']}",
        f"- Chains: {report['chains']}",
        f"- Time span: {report['first_event']} to {report['last_event']}",
        "",
    ]
    if report.get("report_truncated"):
        lines.append(
            f"Showing {report.get('chains_shown', 0)} of {report['chains']} chains "
            f"and {report.get('alerts_shown', 0)} of {report['alerts']} alerts, highest score first. "
            "Pass --full to export every chain and alert."
        )
        lines.append("")
    lines.extend(
        [
            "## Attack chains",
            "",
        ]
    )
    chains = report.get("attack_chains") or []
    if not chains:
        lines.append("No chains were built.")
        lines.append("")
    for chain in chains:
        lines.append(f"### {chain['title']}")
        lines.append("")
        lines.append(f"- Start: {chain['start']}")
        lines.append(f"- End: {chain['end']}")
        lines.append(f"- Score: {chain['score']}")
        lines.append(f"- Tactics: {', '.join(chain['tactics']) or 'unmapped'}")
        lines.append(f"- Techniques: {', '.join(chain['techniques']) or 'unmapped'}")
        lines.append(f"- Summary: {chain['summary']}")
        entities = ", ".join(f"{item['type']}={item['value']}" for item in chain.get("entities") or [])
        lines.append(f"- Entities: {entities or 'none'}")
        lines.append("")
        lines.append("| Time | Severity | Title |")
        lines.append("| --- | --- | --- |")
        for item in chain.get("timeline") or []:
            title = str(item.get("title", "")).replace("|", "/")
            lines.append(f"| {item.get('time', '')} | {item.get('severity', '')} | {title} |")
        lines.append("")
    lines.append("## Alerts")
    lines.append("")
    if not report.get("alert_list"):
        lines.append("No alerts.")
    else:
        lines.append("| Time | Severity | Analytic | Title |")
        lines.append("| --- | --- | --- | --- |")
        for alert in report["alert_list"]:
            title = str(alert["title"]).replace("|", "/")
            lines.append(f"| {alert['start']} | {alert['severity']} | {alert['analytic_id']} | {title} |")
        lines.extend(_evidence_markdown(report["alert_list"]))
    lines.append("")
    lines.append("## Ingest")
    lines.append("")
    ingest = report.get("ingest") or {}
    lines.append(f"- Files ingested: {ingest.get('files_ingested', 0)}")
    lines.append(f"- Records: {ingest.get('records', 0)}")
    lines.append(f"- Malformed: {ingest.get('malformed', 0)}")
    lines.append(f"- Skipped records: {ingest.get('skipped_records', 0)}")
    lines.append("")
    tuning = report.get("tuning") or {}
    if tuning:
        lines.append("## Tuning")
        lines.append("")
        lines.append(f"- File: {tuning.get('path', '')} (sha256 {str(tuning.get('sha256', ''))[:16]})")
        lines.append(f"- Alerts allowed by the file and left out of this report: {tuning.get('suppressed', 0)}")
        lines.append(f"- Alerts whose severity the file changed: {tuning.get('severity_changed', 0)}")
        changed = tuning.get("correlations") or {}
        if isinstance(changed, dict) and changed:
            lines.append(f"- Correlation rules the file changed: {', '.join(sorted(str(name) for name in changed))}")
        expired = tuning.get("expired") or []
        if expired:
            lines.append(f"- Expired entries, which allowed nothing: {len(expired)}")
        lines.append("")
    lines.append("Secret-shaped values are replaced with type and position markers.")
    lines.append("")
    return "\n".join(lines)


_EVIDENCE_HEADINGS = {
    "matched": "Matched events",
    "window": "Events in the alert window with the same entities",
}


def _evidence_markdown(alerts: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for alert in alerts:
        found = alert.get("evidence")
        if not isinstance(found, dict) or not found.get("events"):
            continue
        if not lines:
            lines.extend(["", "## Alert evidence", ""])
        title = " ".join(str(alert["title"]).split())
        lines.append(f"### {alert['start']} {title}")
        lines.append("")
        shown = len(found["events"])
        total = int(found.get("total") or shown)
        heading = _EVIDENCE_HEADINGS.get(str(found.get("kind")), "Events")
        lines.append(f"{heading}, {shown} of {total}:" if total > shown else f"{heading}:")
        lines.append("")
        for line in found["events"]:
            # Event values are attacker controlled: keep each one inside a code span.
            text = format_line(line).replace("`", "'")
            lines.append(f"- `{text}`")
        lines.append("")
    return lines


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value).text
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _redact(item) for key, item in value.items()}
    if isinstance(value, datetime):
        return _iso(value)
    return value


def _iso(value: object) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%dT%H:%M:%SZ")
    return "" if value is None else str(value)


def _split(value: object) -> list[str]:
    if not value:
        return []
    return [part for part in str(value).split(",") if part]


def _load(value: object) -> Any:
    if not value:
        return []
    try:
        return json.loads(str(value))
    except json.JSONDecodeError:
        return []
