"""Score alerts against an external label file.

AIR-DS-2026-001 v1.0.0 has no labels. v1.2.0 is expected to add a timeline.
This scorer does not depend on that release's exact file layout: convert labels
into the schema documented in docs/evaluation/labels.md.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from tracewright.report import build_report
from tracewright.store import CaseStore
from tracewright.timeutil import parse_time


@dataclass
class LabelStep:
    step_id: str
    technique: str
    tactic: str
    start: datetime | None
    end: datetime | None
    entities: list[dict[str, str]]


def load_labels(path: Path) -> tuple[list[LabelStep], bool]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != "tracewright.eval.v1":
        raise ValueError("label file schema must be tracewright.eval.v1")
    steps_raw = raw.get("steps")
    if not isinstance(steps_raw, list):
        raise ValueError("steps must be a list")
    steps: list[LabelStep] = []
    for item in steps_raw:
        if not isinstance(item, dict):
            raise ValueError("each step must be an object")
        entities = item.get("entities") or []
        if not isinstance(entities, list):
            raise ValueError("entities must be a list")
        steps.append(
            LabelStep(
                step_id=str(item.get("id") or ""),
                technique=str(item.get("technique") or "").upper(),
                tactic=str(item.get("tactic") or "").lower(),
                start=parse_time(item.get("start")),
                end=parse_time(item.get("end")),
                entities=[
                    {"type": str(entity.get("type", "")), "value": str(entity.get("value", ""))}
                    for entity in entities
                    if isinstance(entity, dict)
                ],
            )
        )
    return steps, bool(raw.get("exhaustive"))


def score_case(store: CaseStore, labels: Path, slack: timedelta = timedelta(minutes=30)) -> dict[str, Any]:
    steps, exhaustive = load_labels(labels)
    report = build_report(store, full=True)
    alerts = report.get("alert_list") or []
    matched: list[dict[str, str]] = []
    missed: list[str] = []
    for step in steps:
        hit = _match_step(step, alerts, slack)
        if hit is None:
            missed.append(step.step_id or step.technique)
            continue
        matched.append({"step": step.step_id or step.technique, "alert": hit})
    technique_total = len(steps)
    technique_recall = (len(matched) / technique_total) if technique_total else None
    entity_hits = 0
    entity_total = 0
    for step in steps:
        if not step.entities:
            continue
        entity_total += 1
        if _entities_overlap(step, alerts, slack):
            entity_hits += 1
    labelled_tactics = [step.tactic for step in steps if step.tactic]
    best_order = 0.0
    for chain in report.get("attack_chains") or []:
        predicted = [str(item) for item in chain.get("tactics") or []]
        if not labelled_tactics or not predicted:
            continue
        best_order = max(best_order, _lcs(labelled_tactics, predicted) / len(labelled_tactics))
    result: dict[str, Any] = {
        "schema": "tracewright.eval.v1",
        "steps": technique_total,
        "matched_steps": len(matched),
        "technique_recall": technique_recall,
        "entity_steps": entity_total,
        "entity_recall": (entity_hits / entity_total) if entity_total else None,
        "chain_order_score": best_order if labelled_tactics else None,
        "alerts": len(alerts),
        "matched": matched,
        "missed": missed,
        "exhaustive": exhaustive,
        "precision": None,
    }
    if exhaustive and alerts:
        matched_alert_ids = {item["alert"] for item in matched}
        true_alerts = sum(1 for alert in alerts if alert.get("alert_id") in matched_alert_ids)
        result["precision"] = true_alerts / len(alerts)
    return result


def _match_step(step: LabelStep, alerts: list[dict[str, Any]], slack: timedelta) -> str | None:
    for alert in alerts:
        techniques = [str(item).upper() for item in alert.get("techniques") or []]
        tactics = [str(item).lower() for item in alert.get("tactics") or []]
        technique_ok = False
        if step.technique:
            technique_ok = any(
                item == step.technique or item.startswith(step.technique + ".") or step.technique.startswith(item + ".")
                for item in techniques
            )
        tactic_ok = bool(step.tactic) and step.tactic in tactics
        if step.technique and not technique_ok:
            continue
        if not step.technique and not tactic_ok:
            continue
        if step.start or step.end:
            if not _overlaps(step, alert, slack):
                continue
        return str(alert.get("alert_id") or "")
    return None


def _overlaps(step: LabelStep, alert: dict[str, Any], slack: timedelta) -> bool:
    start = _parse(alert.get("start"))
    end = _parse(alert.get("end")) or start
    if start is None:
        return False
    label_start = (step.start or step.end or start) - slack
    label_end = (step.end or step.start or end or start) + slack
    return start <= label_end and (end or start) >= label_start


def _entities_overlap(step: LabelStep, alerts: list[dict[str, Any]], slack: timedelta) -> bool:
    wanted = {(item["type"], item["value"].lower()) for item in step.entities if item.get("value")}
    if not wanted:
        return False
    for alert in alerts:
        if step.technique:
            techniques = [str(item).upper() for item in alert.get("techniques") or []]
            if not any(item == step.technique or item.startswith(step.technique + ".") for item in techniques):
                continue
        if (step.start or step.end) and not _overlaps(step, alert, slack):
            continue
        have = {
            (str(item.get("type")), str(item.get("value", "")).lower())
            for item in alert.get("entities") or []
            if isinstance(item, dict)
        }
        if wanted & have:
            return True
    return False


def _parse(value: object) -> datetime | None:
    return parse_time(value) if value else None


def _lcs(left: list[str], right: list[str]) -> int:
    prev = [0] * (len(right) + 1)
    for item in left:
        current = [0]
        for index, other in enumerate(right):
            if item == other:
                current.append(prev[index] + 1)
            else:
                current.append(max(current[-1], prev[index + 1]))
        prev = current
    return prev[-1]
