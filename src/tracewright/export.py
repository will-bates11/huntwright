"""Alerts as Elastic Common Schema (ECS) documents and OCSF Detection Findings.

Both formats are written one JSON object per line, so a SIEM can load the file with its
usual NDJSON reader. Values go through the same redaction as the JSON report, and alert
text comes from rules and logs, so it is written as data and never interpreted.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import PureWindowsPath
from typing import Any

from tracewright import __version__
from tracewright.evidence import evidence_for_row
from tracewright.redact import redact_text
from tracewright.store import CaseStore

ECS_VERSION = "8.17.0"
OCSF_VERSION = "1.5.0"

# Enterprise ATT&CK tactics, by the short names Tracewright stores.
TACTICS = {
    "reconnaissance": ("TA0043", "Reconnaissance"),
    "resource-development": ("TA0042", "Resource Development"),
    "initial-access": ("TA0001", "Initial Access"),
    "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"),
    "privilege-escalation": ("TA0004", "Privilege Escalation"),
    "defense-evasion": ("TA0005", "Defense Evasion"),
    "credential-access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"),
    "lateral-movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"),
    "command-and-control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"),
    "impact": ("TA0040", "Impact"),
}

# OCSF severity_id, also used as the ECS event.severity number so both exports agree.
SEVERITY_ID = {"info": 1, "informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
_SEVERITY_NAME = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}

_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
_ATTACK_URL = "https://attack.mitre.org"


def iter_ecs(store: CaseStore) -> Iterator[dict[str, Any]]:
    for alert in _alerts(store):
        yield _redact(ecs_document(alert))


def iter_ocsf(store: CaseStore) -> Iterator[dict[str, Any]]:
    for alert in _alerts(store):
        yield _redact(ocsf_finding(alert))


def write_ndjson(documents: Iterator[dict[str, Any]], path: str) -> int:
    count = 0
    with open(path, "w", encoding="utf-8") as handle:
        for document in documents:
            handle.write(json.dumps(document, separators=(",", ":"), ensure_ascii=False))
            handle.write("\n")
            count += 1
    return count


def ecs_document(alert: dict[str, Any]) -> dict[str, Any]:
    entities = alert["entities"]
    severity = _severity_id(alert["severity"])
    event: dict[str, Any] = {
        "kind": "alert",
        "category": ["intrusion_detection"],
        "type": ["info"],
        "id": alert["alert_id"],
        "module": "tracewright",
        "dataset": "tracewright.alert",
        "severity": severity,
    }
    if alert["start"] is not None:
        event["start"] = _iso(alert["start"])
    if alert["end"] is not None:
        event["end"] = _iso(alert["end"])
    document: dict[str, Any] = {
        "@timestamp": _iso(alert["start"] or alert["end"] or datetime.now(UTC)),
        "ecs": {"version": ECS_VERSION},
        "message": alert["title"],
        "event": event,
        "rule": {
            "id": alert["analytic_id"],
            "name": alert["title"],
            "ruleset": alert["source"],
        },
        "observer": {"product": "Tracewright", "vendor": "Tracewright", "version": __version__},
    }
    if alert["description"]:
        document["rule"]["description"] = alert["description"]
    threat = _ecs_threat(alert["tactics"], alert["techniques"])
    if threat:
        document["threat"] = threat
    hosts, users, ips = entities.get("host", []), entities.get("user", []), entities.get("ip", [])
    if hosts:
        document["host"] = {"name": hosts[0]}
    if users:
        document["user"] = {"name": users[0]}
    related: dict[str, list[str]] = {}
    if hosts:
        related["hosts"] = hosts
    if users:
        related["user"] = users
    if ips:
        related["ip"] = ips
    if related:
        document["related"] = related
    extra: dict[str, Any] = {"evidence_count": alert["evidence_count"]}
    found = alert.get("evidence") or {}
    if found.get("events"):
        extra["evidence"] = found
    for kind in ("resource", "session", "token"):
        if entities.get(kind):
            extra[kind + "s"] = entities[kind]
    if entities.get("bad_ip"):
        extra["addresses"] = entities["bad_ip"]
    document["tracewright"] = extra
    return document


def ocsf_finding(alert: dict[str, Any]) -> dict[str, Any]:
    entities = alert["entities"]
    severity = _severity_id(alert["severity"])
    start = _millis(alert["start"])
    end = _millis(alert["end"])
    time = start if start is not None else end if end is not None else _millis(datetime.now(UTC))
    info: dict[str, Any] = {
        "uid": alert["alert_id"],
        "title": alert["title"],
        "analytic": {
            "uid": alert["analytic_id"],
            "name": alert["title"],
            "type_id": 1,
            "type": "Rule",
            "category": alert["source"],
        },
        "types": [alert["source"]],
    }
    if alert["description"]:
        info["desc"] = alert["description"]
    if start is not None:
        info["first_seen_time"] = start
    if end is not None:
        info["last_seen_time"] = end
    attacks = _ocsf_attacks(alert["tactics"], alert["techniques"])
    if attacks:
        info["attacks"] = attacks
    finding: dict[str, Any] = {
        "activity_id": 1,
        "activity_name": "Create",
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "type_uid": 200401,
        "type_name": "Detection Finding: Create",
        "severity_id": severity,
        "severity": _SEVERITY_NAME[severity],
        "status_id": 1,
        "status": "New",
        "time": time,
        "message": alert["title"],
        "count": alert["evidence_count"],
        "metadata": {
            "version": OCSF_VERSION,
            "uid": alert["alert_id"],
            "product": {"name": "Tracewright", "vendor_name": "Tracewright", "version": __version__},
        },
        "finding_info": info,
    }
    if start is not None:
        finding["start_time"] = start
    if end is not None:
        finding["end_time"] = end
    observables: list[dict[str, Any]] = []
    hosts, users = entities.get("host", []), entities.get("user", [])
    if hosts:
        # Unknown device type: the alert names the host but not what kind of machine it is.
        finding["device"] = {"hostname": hosts[0], "type_id": 0, "type": "Unknown"}
        observables += [_observable("device.hostname", 1, "Hostname", host) for host in hosts]
    if users:
        finding["actor"] = {"user": {"name": users[0]}}
        observables += [_observable("actor.user.name", 4, "User Name", user) for user in users]
    if entities.get("resource"):
        finding["resources"] = [{"name": value} for value in entities["resource"]]
        observables += [_observable("resources.name", 10, "Resource UID", value) for value in entities["resource"]]
    unmapped: dict[str, Any] = {}
    if entities.get("ip"):
        unmapped["ips"] = entities["ip"]
        observables += [_observable("unmapped.ips", 2, "IP Address", value) for value in entities["ip"]]
    for kind in ("session", "token"):
        if entities.get(kind):
            unmapped[kind + "s"] = entities[kind]
    if entities.get("bad_ip"):
        unmapped["addresses"] = entities["bad_ip"]
    found = alert.get("evidence") or {}
    if found.get("events"):
        finding["evidences"] = [_ocsf_evidence(line, str(found.get("kind"))) for line in found["events"]]
        unmapped["evidence_kind"] = found.get("kind")
        unmapped["evidence_total"] = found.get("total")
    if observables:
        finding["observables"] = observables
    if unmapped:
        finding["unmapped"] = unmapped
    return finding


def _alerts(store: CaseStore) -> Iterator[dict[str, Any]]:
    rows = store.execute(
        """
        SELECT alert_id, analytic_id, title, severity, event_time, end_time, description,
               tactics, techniques, entities, evidence_count, source, evidence_ids
        FROM alerts
        ORDER BY event_time, alert_id
        """
    ).fetchall()
    store.rebuild_deduped()
    for row in rows:
        yield {
            "alert_id": str(row[0]),
            "analytic_id": str(row[1] or ""),
            "title": str(row[2] or ""),
            "severity": str(row[3] or ""),
            "start": row[4],
            "end": row[5],
            "description": str(row[6] or "").strip(),
            "tactics": _split(row[7]),
            "techniques": _split(row[8]),
            "entities": _entities(row[9]),
            "evidence_count": int(row[10] or 0),
            "source": str(row[11] or ""),
            "evidence": evidence_for_row(
                store,
                {
                    "event_time": row[4],
                    "end_time": row[5],
                    "entities": row[9],
                    "evidence_ids": row[12],
                    "evidence_count": row[10],
                },
            ),
        }


def _entities(raw: object) -> dict[str, list[str]]:
    """Group stored entities by kind. Addresses that do not parse are kept apart, because
    an ECS ip field rejects the whole document when one value is not an address."""
    grouped: dict[str, list[str]] = {}
    try:
        items = json.loads(str(raw)) if raw else []
    except json.JSONDecodeError:
        return grouped
    if not isinstance(items, list):
        return grouped
    for item in items:
        if not isinstance(item, dict):
            continue
        kind, value = str(item.get("type") or ""), str(item.get("value") or "").strip()
        if not kind or not value:
            continue
        if kind == "ip":
            try:
                value = str(ipaddress.ip_address(value))
            except ValueError:
                kind = "bad_ip"
        values = grouped.setdefault(kind, [])
        if value not in values:
            values.append(value)
    return grouped


def _ecs_threat(tactics: list[str], techniques: list[str]) -> dict[str, Any]:
    known = [TACTICS[name] for name in tactics if name in TACTICS]
    parents: list[str] = []
    subs: list[str] = []
    for technique in _techniques(techniques):
        parent = technique.split(".")[0]
        if parent not in parents:
            parents.append(parent)
        if "." in technique and technique not in subs:
            subs.append(technique)
    if not known and not parents:
        return {}
    threat: dict[str, Any] = {"framework": "MITRE ATT&CK"}
    if known:
        threat["tactic"] = {
            "id": [uid for uid, _ in known],
            "name": [name for _, name in known],
            "reference": [f"{_ATTACK_URL}/tactics/{uid}/" for uid, _ in known],
        }
    if parents:
        technique_out: dict[str, Any] = {
            "id": parents,
            "reference": [f"{_ATTACK_URL}/techniques/{uid}/" for uid in parents],
        }
        if subs:
            technique_out["subtechnique"] = {
                "id": subs,
                "reference": [f"{_ATTACK_URL}/techniques/{uid.replace('.', '/')}/" for uid in subs],
            }
        threat["technique"] = technique_out
    return threat


def _ocsf_attacks(tactics: list[str], techniques: list[str]) -> list[dict[str, Any]]:
    """One attack entry per technique. A Tracewright alert does not say which of its
    tactics goes with which technique, so each entry carries the first tactic only when
    the alert has exactly one, and tactics without techniques get entries of their own."""
    known = [TACTICS[name] for name in tactics if name in TACTICS]
    single = known[0] if len(known) == 1 else None
    attacks: list[dict[str, Any]] = []
    for technique in _techniques(techniques):
        parent = technique.split(".")[0]
        entry: dict[str, Any] = {
            "technique": {"uid": parent, "src_url": f"{_ATTACK_URL}/techniques/{parent}/"},
        }
        if "." in technique:
            entry["sub_technique"] = {
                "uid": technique,
                "src_url": f"{_ATTACK_URL}/techniques/{technique.replace('.', '/')}/",
            }
        if single is not None:
            entry["tactic"] = {"uid": single[0], "name": single[1], "src_url": f"{_ATTACK_URL}/tactics/{single[0]}/"}
        attacks.append(entry)
    if single is None or not attacks:
        for uid, name in known:
            attacks.append({"tactic": {"uid": uid, "name": name, "src_url": f"{_ATTACK_URL}/tactics/{uid}/"}})
    return attacks


_EVIDENCE_NAMES = {"matched": "Matched event", "window": "Event in the alert window"}


def _ocsf_evidence(line: dict[str, Any], kind: str) -> dict[str, Any]:
    """One evidence line as an OCSF evidences entry. The whole line goes in data; the
    fields OCSF names (actor, source address, device, process) are filled as well so a
    SIEM can search them."""
    entry: dict[str, Any] = {"name": _EVIDENCE_NAMES.get(kind, "Event"), "data": line}
    if line.get("user"):
        entry["actor"] = {"user": {"name": line["user"]}}
    if line.get("source_ip"):
        try:
            entry["src_endpoint"] = {"ip": str(ipaddress.ip_address(str(line["source_ip"])))}
        except ValueError:
            pass
    if line.get("host"):
        entry["device"] = {"hostname": line["host"], "type_id": 0, "type": "Unknown"}
    process: dict[str, Any] = {}
    if line.get("command_line"):
        process["cmd_line"] = line["command_line"]
    if line.get("process"):
        process["name"] = PureWindowsPath(str(line["process"])).name
    if process:
        entry["process"] = process
    return entry


def _techniques(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        technique = value.strip().upper()
        if _TECHNIQUE.fullmatch(technique) and technique not in out:
            out.append(technique)
    return out


def _severity_id(severity: str) -> int:
    return SEVERITY_ID.get(severity.strip().lower(), 0)


def _observable(name: str, type_id: int, type_name: str, value: str) -> dict[str, Any]:
    return {"name": name, "type_id": type_id, "type": type_name, "value": value}


def _as_utc(value: datetime) -> datetime:
    # Stored times are naive UTC.
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _as_utc(value).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _millis(value: datetime | None) -> int | None:
    if value is None:
        return None
    return int(_as_utc(value).timestamp() * 1000)


def _split(value: object) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in str(value).split(",") if part.strip()]


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value).text
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    return value
