"""Link alerts that share a user, host, address, session, or token into a chain."""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Protocol

from tracewright.models import Entity, stable_id
from tracewright.redact import redact_text


class AlertView(Protocol):
    alert_id: str
    analytic_id: str
    title: str
    severity: str
    event_time: datetime | None
    end_time: datetime | None
    description: str
    tactics: list[str]
    techniques: list[str]
    entities: list[Entity]


_WEIGHT = {"critical": 40, "high": 20, "medium": 10, "low": 5, "info": 1}
_LINK_TYPES = {"user", "ip", "host", "session", "token"}
_DEFAULT_WINDOW = timedelta(hours=8)


def build_chains(alerts: Sequence[AlertView], window: timedelta = _DEFAULT_WINDOW) -> list[dict[str, object]]:
    if not alerts:
        return []
    order = sorted(range(len(alerts)), key=lambda index: alerts[index].event_time or datetime.min)
    parent = list(range(len(alerts)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left: int, right: int) -> None:
        root_left, root_right = find(left), find(right)
        if root_left != root_right:
            parent[root_right] = root_left

    buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, alert in enumerate(alerts):
        for entity in alert.entities:
            if entity.type not in _LINK_TYPES:
                continue
            buckets[entity.key()].append(index)
    for indexes in buckets.values():
        if len(indexes) > 40:
            # A value on dozens of alerts is usually a shared service account, not one chain.
            continue
        indexes.sort(key=lambda index: alerts[index].event_time or datetime.min)
        for left, right in zip(indexes, indexes[1:], strict=False):
            start = alerts[left].event_time
            end = alerts[right].event_time
            if start and end and abs(end - start) <= window:
                union(left, right)

    groups: dict[int, list[int]] = defaultdict(list)
    for index in order:
        groups[find(index)].append(index)

    chains: list[dict[str, object]] = []
    for indexes in groups.values():
        if not indexes:
            continue
        members = [alerts[index] for index in indexes]
        members.sort(key=lambda alert: alert.event_time or datetime.min)
        # Drop isolated low/info alerts so the chain list stays about intrusion paths.
        if len(members) == 1 and members[0].severity in {"low", "info"}:
            continue
        chains.append(_chain(members))
    chains.sort(key=_chain_score, reverse=True)
    return chains


def _chain_score(item: dict[str, object]) -> float:
    value = item.get("score")
    if isinstance(value, int | float):
        return float(value)
    return 0.0


def _chain(members: Sequence[AlertView]) -> dict[str, object]:
    tactics: list[str] = []
    techniques: list[str] = []
    entities: list[Entity] = []
    seen_entities: set[tuple[str, str]] = set()
    timeline: list[dict[str, object]] = []
    for alert in members:
        for tactic in alert.tactics:
            if tactic not in tactics:
                tactics.append(tactic)
        for technique in alert.techniques:
            if technique not in techniques:
                techniques.append(technique)
        for entity in alert.entities:
            if entity.key() in seen_entities:
                continue
            seen_entities.add(entity.key())
            entities.append(entity)
        timeline.append(
            {
                "time": _iso(alert.event_time),
                "end": _iso(alert.end_time),
                "kind": "alert",
                "title": alert.title,
                "severity": alert.severity,
                "analytic_id": alert.analytic_id,
                "detail": alert.description,
                "techniques": alert.techniques,
            }
        )
    score = sum(_WEIGHT.get(alert.severity, 0) for alert in members) + 8 * len(techniques)
    title = _title(members)
    summary = redact_text(
        f"{len(members)} alerts from {_iso(members[0].event_time)} to {_iso(members[-1].end_time)}. "
        f"Tactics: {', '.join(tactics) or 'unmapped'}."
    ).text
    identity = "|".join(alert.alert_id for alert in members)
    return {
        "chain_id": stable_id("chain", identity),
        "title": title,
        "event_time": members[0].event_time,
        "end_time": members[-1].end_time or members[-1].event_time,
        "score": float(score),
        "tactics": tactics,
        "techniques": techniques,
        "summary": summary,
        "entities": [{"type": entity.type, "value": entity.value} for entity in entities],
        "timeline": timeline,
    }


def _title(members: Sequence[AlertView]) -> str:
    ids = {alert.analytic_id for alert in members}
    if "TW-FOOTHOLD-001" in ids:
        return "Web foothold to cloud privilege escalation"
    if any(alert.severity == "critical" for alert in members):
        return next(alert.title for alert in members if alert.severity == "critical")
    ranked = sorted(members, key=lambda alert: _WEIGHT.get(alert.severity, 0), reverse=True)
    return ranked[0].title


def _iso(value: datetime | None) -> str:
    if value is None:
        return ""
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def chain_rows(chains: list[dict[str, object]]) -> list[tuple[object, ...]]:
    rows: list[tuple[object, ...]] = []
    for chain in chains:
        tactics = chain["tactics"] if isinstance(chain["tactics"], list) else []
        techniques = chain["techniques"] if isinstance(chain["techniques"], list) else []
        rows.append(
            (
                chain["chain_id"],
                chain["title"],
                chain["event_time"],
                chain["end_time"],
                chain["score"],
                ",".join(str(item) for item in tactics),
                ",".join(str(item) for item in techniques),
                chain["summary"],
                json.dumps(chain["entities"]),
                json.dumps(chain["timeline"]),
            )
        )
    return rows
