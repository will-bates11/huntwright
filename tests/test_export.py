"""ECS and OCSF alert export. Values are synthetic."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from tracewright.cli import main as cli_main
from tracewright.export import ecs_document, iter_ecs, iter_ocsf, ocsf_finding
from tracewright.files import case_db_path
from tracewright.store import CaseStore

SECRET = "password=" + "SyntheticValue123"


def _insert(store: CaseStore, **values: Any) -> None:
    row = {
        "alert_id": "a1",
        "analytic_id": "sigma:tw-test",
        "title": "Test alert",
        "severity": "high",
        "event_time": datetime(2026, 1, 2, 3, 4, 5, 678000),
        "end_time": datetime(2026, 1, 2, 3, 9, 0),
        "description": "A synthetic alert.",
        "tactics": "credential-access",
        "techniques": "T1003.001",
        "entities": json.dumps(
            [
                {"type": "host", "value": "ws01.example.test"},
                {"type": "user", "value": "alex"},
                {"type": "ip", "value": "192.0.2.10"},
                {"type": "resource", "value": "C:\\Windows\\System32\\lsass.exe"},
            ]
        ),
        "evidence_count": 3,
        "source": "sigma",
    }
    row.update(values)
    columns = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    store.execute(f"INSERT INTO alerts ({columns}) VALUES ({marks})", list(row.values()))


@pytest.fixture()
def store(tmp_path: Path) -> CaseStore:
    case = CaseStore(tmp_path / "case.duckdb")
    _insert(case)
    return case


def test_ecs_document(store: CaseStore) -> None:
    (doc,) = list(iter_ecs(store))
    assert doc["@timestamp"] == "2026-01-02T03:04:05.678Z"
    assert doc["event"]["kind"] == "alert"
    assert doc["event"]["category"] == ["intrusion_detection"]
    assert doc["event"]["severity"] == 4
    assert doc["event"]["end"] == "2026-01-02T03:09:00.000Z"
    assert doc["rule"] == {
        "id": "sigma:tw-test",
        "name": "Test alert",
        "ruleset": "sigma",
        "description": "A synthetic alert.",
    }
    threat = doc["threat"]
    assert threat["framework"] == "MITRE ATT&CK"
    assert threat["tactic"]["id"] == ["TA0006"] and threat["tactic"]["name"] == ["Credential Access"]
    # ECS puts the parent in technique.id and the full id under subtechnique.
    assert threat["technique"]["id"] == ["T1003"]
    assert threat["technique"]["subtechnique"]["id"] == ["T1003.001"]
    assert threat["technique"]["subtechnique"]["reference"] == ["https://attack.mitre.org/techniques/T1003/001/"]
    assert doc["host"] == {"name": "ws01.example.test"} and doc["user"] == {"name": "alex"}
    assert doc["related"] == {"hosts": ["ws01.example.test"], "user": ["alex"], "ip": ["192.0.2.10"]}
    assert doc["tracewright"]["resources"] == ["C:\\Windows\\System32\\lsass.exe"]


def test_ocsf_finding(store: CaseStore) -> None:
    (finding,) = list(iter_ocsf(store))
    assert finding["class_uid"] == 2004 and finding["category_uid"] == 2
    assert finding["activity_id"] == 1 and finding["type_uid"] == 200401
    assert finding["severity_id"] == 4 and finding["severity"] == "High"
    assert finding["time"] == 1767323045678
    assert finding["end_time"] == 1767323340000
    assert finding["metadata"]["version"] == "1.5.0"
    assert finding["metadata"]["product"]["vendor_name"] == "Tracewright"
    info = finding["finding_info"]
    assert info["uid"] == "a1" and info["title"] == "Test alert"
    assert info["analytic"]["uid"] == "sigma:tw-test" and info["analytic"]["type_id"] == 1
    assert info["attacks"] == [
        {
            "technique": {"uid": "T1003", "src_url": "https://attack.mitre.org/techniques/T1003/"},
            "sub_technique": {"uid": "T1003.001", "src_url": "https://attack.mitre.org/techniques/T1003/001/"},
            "tactic": {
                "uid": "TA0006",
                "name": "Credential Access",
                "src_url": "https://attack.mitre.org/tactics/TA0006/",
            },
        }
    ]
    assert finding["device"]["hostname"] == "ws01.example.test"
    assert finding["actor"] == {"user": {"name": "alex"}}
    kinds = {(item["name"], item["type_id"], item["value"]) for item in finding["observables"]}
    assert ("device.hostname", 1, "ws01.example.test") in kinds
    assert ("actor.user.name", 4, "alex") in kinds
    assert ("unmapped.ips", 2, "192.0.2.10") in kinds


def test_tactics_without_a_single_pairing_are_listed_apart() -> None:
    alert = {
        "alert_id": "a2",
        "analytic_id": "TW-X",
        "title": "x",
        "severity": "medium",
        "start": datetime(2026, 1, 1),
        "end": None,
        "description": "",
        "tactics": ["persistence", "privilege-escalation", "not-a-tactic"],
        "techniques": ["T1547.001", "nonsense", "t1053"],
        "entities": {},
        "evidence_count": 1,
        "source": "native",
    }
    attacks = ocsf_finding(alert)["finding_info"]["attacks"]
    # Two tactics and two techniques with no stated pairing: no technique is given a tactic.
    assert [item.get("technique", {}).get("uid") for item in attacks] == ["T1547", "T1053", None, None]
    assert [item["tactic"]["uid"] for item in attacks if "tactic" in item] == ["TA0003", "TA0004"]
    ecs = ecs_document(alert)
    assert ecs["threat"]["tactic"]["id"] == ["TA0003", "TA0004"]
    assert ecs["threat"]["technique"]["id"] == ["T1547", "T1053"]
    assert "host" not in ecs and "related" not in ecs
    assert "end" not in ecs["event"]


def test_bad_entities_do_not_break_the_export(tmp_path: Path) -> None:
    case = CaseStore(tmp_path / "case.duckdb")
    _insert(
        case,
        alert_id="b1",
        severity="weird",
        tactics=None,
        techniques=None,
        entities=json.dumps([{"type": "ip", "value": "999.1.1.1"}, {"type": "user"}, "junk", {"value": "x"}]),
    )
    _insert(case, alert_id="b2", entities="{not json")
    ecs = list(iter_ecs(case))
    ocsf = list(iter_ocsf(case))
    first = next(doc for doc in ecs if doc["event"]["id"] == "b1")
    # An address that does not parse never reaches an ECS ip field.
    assert "related" not in first
    assert first["tracewright"]["addresses"] == ["999.1.1.1"]
    assert first["event"]["severity"] == 0 and "threat" not in first
    finding = next(doc for doc in ocsf if doc["finding_info"]["uid"] == "b1")
    assert finding["severity_id"] == 0 and finding["severity"] == "Unknown"
    assert "attacks" not in finding["finding_info"]


def test_export_redacts_secret_shaped_text(tmp_path: Path) -> None:
    case = CaseStore(tmp_path / "case.duckdb")
    _insert(case, description=f"net use with {SECRET}")
    assert SECRET not in json.dumps(list(iter_ecs(case)))
    assert SECRET not in json.dumps(list(iter_ocsf(case)))


@pytest.mark.parametrize("fmt", ["ecs", "ocsf"])
def test_report_cli_writes_one_alert_per_line(tmp_path: Path, fmt: str) -> None:
    cases = tmp_path / "cases"
    case = CaseStore(case_db_path("demo", cases))
    _insert(case)
    _insert(case, alert_id="a2", event_time=datetime(2026, 1, 3))
    case.close()
    out = tmp_path / f"alerts.{fmt}.ndjson"
    args = ["report", "--case-dir", str(cases), "--case", "demo", "--format", fmt, "--output", str(out)]
    assert cli_main(args) == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    docs = [json.loads(line) for line in lines]
    if fmt == "ecs":
        assert [doc["event"]["id"] for doc in docs] == ["a1", "a2"]
    else:
        assert [doc["finding_info"]["uid"] for doc in docs] == ["a1", "a2"]


def test_exports_carry_redacted_evidence(tmp_path: Path) -> None:
    from tracewright.models import Event

    password = "Synth" + "Value9x"
    case = CaseStore(tmp_path / "case.duckdb")
    case.insert_events(
        [
            Event(
                event_time=datetime(2026, 1, 2, 3, 4, 5),
                event_action="process_start",
                event_provider="test",
                user_name="alex",
                host_name="ws01.example.test",
                source_ip="not-an-ip",
                process_name="C:\\Windows\\System32\\net.exe",
                process_command_line=f"net use \\\\fs01.example.test\\c$ {password} /user:alex",
            ).seal("synthetic.jsonl", 1)
        ]
    )
    (event_id,) = case.execute("SELECT event_id FROM events").fetchone() or ("",)
    _insert(case, evidence_ids=json.dumps([event_id]), evidence_count=1)
    (doc,) = list(iter_ecs(case))
    (finding,) = list(iter_ocsf(case))
    assert password not in json.dumps(doc) and password not in json.dumps(finding)
    (line,) = doc["tracewright"]["evidence"]["events"]
    assert line["host"] == "ws01.example.test" and "[REDACTED:password@" in line["command_line"]
    (entry,) = finding["evidences"]
    assert entry["name"] == "Matched event"
    assert entry["actor"] == {"user": {"name": "alex"}}
    assert entry["process"]["name"] == "net.exe"
    # A source value that is not an address stays in data and never reaches src_endpoint.ip.
    assert "src_endpoint" not in entry and entry["data"]["source_ip"] == "not-an-ip"
    assert finding["unmapped"]["evidence_kind"] == "matched"


def test_alerts_without_events_export_no_evidence(store: CaseStore) -> None:
    (doc,) = list(iter_ecs(store))
    (finding,) = list(iter_ocsf(store))
    assert "evidence" not in doc["tracewright"]
    assert "evidences" not in finding
