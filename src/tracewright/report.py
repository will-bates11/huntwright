"""JSON and Markdown case reports. Every string is redacted again on the way out."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from tracewright.redact import redact_text
from tracewright.store import CaseStore


def build_report(store: CaseStore) -> dict[str, Any]:
    store.rebuild_deduped()
    ingest_raw = store.meta_get("ingest_report")
    try:
        ingest = json.loads(ingest_raw) if ingest_raw else {}
    except json.JSONDecodeError:
        ingest = {}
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
    chains = []
    for row in store.execute(
        """
        SELECT chain_id, title, event_time, end_time, score, tactics, techniques,
               summary, entities, timeline
        FROM chains
        ORDER BY score DESC, event_time
        """
    ).fetchall():
        chains.append(
            {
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
        )
    alerts = []
    for row in store.execute(
        """
        SELECT alert_id, analytic_id, title, severity, event_time, end_time, description,
               tactics, techniques, entities, evidence_count, source
        FROM alerts
        ORDER BY event_time, severity
        """
    ).fetchall():
        alerts.append(
            {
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
            }
        )
    report = {
        "generator": "tracewright",
        "events": counts[0],
        "deduped_events": counts[1],
        "alerts": counts[2],
        "chains": counts[3],
        "first_event": _iso(counts[4]),
        "last_event": _iso(counts[5]),
        "ingest": ingest,
        "attack_chains": chains,
        "alert_list": alerts,
    }
    return _redact(report)


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Tracewright case report",
        "",
        f"- Events: {report['events']} ({report['deduped_events']} after duplicate-export collapse)",
        f"- Alerts: {report['alerts']}",
        f"- Chains: {report['chains']}",
        f"- Time span: {report['first_event']} to {report['last_event']}",
        "",
        "## Attack chains",
        "",
    ]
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
    lines.append("")
    lines.append("## Ingest")
    lines.append("")
    ingest = report.get("ingest") or {}
    lines.append(f"- Files ingested: {ingest.get('files_ingested', 0)}")
    lines.append(f"- Records: {ingest.get('records', 0)}")
    lines.append(f"- Malformed: {ingest.get('malformed', 0)}")
    lines.append(f"- Skipped records: {ingest.get('skipped_records', 0)}")
    lines.append("")
    lines.append("Secret-shaped values are replaced with type and position markers.")
    lines.append("")
    return "\n".join(lines)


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
