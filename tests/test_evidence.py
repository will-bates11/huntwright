"""Evidence lines behind alerts. Every value is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.evidence import alert_evidence, format_line
from tracewright.models import Event
from tracewright.report import alert_by_id, build_report, list_alerts, render_markdown
from tracewright.store import CaseStore

T0 = datetime(2026, 3, 4, 10, 0, 0)
PW = "Synth" + "Value9x"


def _event(index: int, **fields: object) -> Event:
    values: dict[str, object] = {
        "event_time": T0 + timedelta(minutes=index),
        "event_action": "logon",
        "event_provider": "test",
        "user_name": "alex",
        "host_name": "ws01.example.com",
        "source_ip": "192.0.2.10",
    }
    values.update(fields)
    return Event(**values).seal("synthetic.jsonl", index)  # type: ignore[arg-type]


@pytest.fixture
def store(tmp_path: Path) -> CaseStore:
    case = CaseStore(tmp_path / "case.duckdb")
    events = [_event(i) for i in range(12)]
    events.append(_event(20, user_name="CORP\\Alex", event_action="process"))
    events.append(_event(21, user_name="blair", source_ip="198.51.100.7"))
    events.append(
        _event(
            22,
            event_action="process_start",
            process_name="C:\\Windows\\System32\\net.exe",
            process_command_line=f"net use Z: \\\\fs01.example.com\\share {PW} /user:CORP\\alex",
        )
    )
    case.insert_events(events)
    case.rebuild_deduped(force=True)
    yield case
    case.close()


def _ids(store: CaseStore, action: str) -> list[str]:
    rows = store.execute("SELECT event_id FROM events WHERE event_action = ?", [action]).fetchall()
    return [str(row[0]) for row in rows]


def test_matched_events_come_from_the_stored_ids(store: CaseStore) -> None:
    found = alert_evidence(
        store,
        evidence_ids=_ids(store, "process_start"),
        entities=[],
        start=None,
        end=None,
        evidence_count=3,
    )
    assert found["kind"] == "matched"
    assert found["total"] == 3
    (line,) = found["events"]
    assert line["action"] == "process_start"
    assert line["process"] == "C:\\Windows\\System32\\net.exe"
    assert line["file"] == "synthetic.jsonl"
    assert PW not in json.dumps(found)
    assert "[REDACTED:password@" in line["command_line"]
    assert PW not in format_line(line)


def test_window_keeps_entity_matches_and_the_last_event(store: CaseStore) -> None:
    found = alert_evidence(
        store,
        evidence_ids=[],
        entities=[{"type": "user", "value": "alex"}, {"type": "ip", "value": "192.0.2.10"}],
        start=T0,
        end=T0 + timedelta(minutes=30),
        limit=4,
    )
    assert found["kind"] == "window"
    # Twelve logons, the domain-qualified CORP\Alex row and the net.exe row share the user
    # and address; blair from another address does not.
    assert found["total"] == 14
    times = [line["time"] for line in found["events"]]
    assert len(times) == 4
    assert times[:3] == sorted(times[:3]) and times[0] == "2026-03-04T10:00:00.000Z"
    assert times[-1] == "2026-03-04T10:22:00.000Z"
    assert all(line.get("user") != "blair" for line in found["events"])


def test_window_needs_a_start_and_reports_none_when_empty(store: CaseStore) -> None:
    empty = {"kind": "none", "total": 0, "events": []}
    assert alert_evidence(store, evidence_ids=[], entities=[], start=None, end=None) == empty
    later = T0 + timedelta(days=2)
    found = alert_evidence(store, evidence_ids=[], entities=[{"type": "user", "value": "alex"}], start=later, end=later)
    assert found == empty


def test_hostile_ids_and_values_are_parameters(store: CaseStore) -> None:
    found = alert_evidence(
        store,
        evidence_ids=["x' OR '1'='1"],
        entities=[{"type": "user", "value": "alex') OR ('1'='1"}],
        start=T0,
        end=T0 + timedelta(minutes=30),
    )
    assert found["kind"] == "none"


def _alert(store: CaseStore, ids: list[str]) -> None:
    store.execute(
        """
        INSERT INTO alerts (alert_id, analytic_id, title, severity, event_time, end_time,
                            description, tactics, techniques, entities, evidence_count,
                            evidence_ids, source)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            "al1",
            "sigma:tw-net-use",
            "Share mapped with `credentials`\nand a newline",
            "medium",
            T0 + timedelta(minutes=22),
            T0 + timedelta(minutes=22),
            "Synthetic.",
            "lateral-movement",
            "T1021.002",
            json.dumps([{"type": "user", "value": "alex"}]),
            1,
            json.dumps(ids),
            "sigma",
        ],
    )


def test_reports_and_the_alert_lookup_carry_evidence(store: CaseStore) -> None:
    _alert(store, _ids(store, "process_start"))
    alerts, _ = list_alerts(store, limit=10)
    assert "evidence" not in alerts[0] and alerts[0]["alert_id"] == "al1"
    detail = alert_by_id(store, "al1")
    assert detail is not None and detail["evidence"]["kind"] == "matched"
    assert alert_by_id(store, "missing") is None
    assert alert_by_id(store, "x" * 500) is None
    report = build_report(store)
    text = render_markdown(report)
    assert PW not in json.dumps(report) and PW not in text
    assert "## Alert evidence" in text and "Matched events" in text
    # A newline in a title must not end the Markdown heading early.
    assert "### 2026-03-04T10:22:00Z Share mapped with `credentials` and a newline" in text
