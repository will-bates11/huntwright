"""Splunk search exports: each row is read as the event in its _raw.

Splunk's export writes one {"preview": ..., "result": {...}} object per line, and its
results endpoint writes {"results": [...]}. Every value here is invented.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from tracewright.ingest.normalize import normalize
from tracewright.ingest.read import ReadError, iter_records
from tracewright.models import Event


def _row(raw: str | None, when: str | None = "2026-12-14T09:02:00.000-05:00", **fields: object) -> dict:
    result: dict[str, object] = {"host": "web01", "sourcetype": "example", **fields}
    if raw is not None:
        result["_raw"] = raw
    if when is not None:
        result["_time"] = when
    return {"preview": False, "result": result}


def _events(path: Path) -> tuple[list[Event], list[ReadError]]:
    events: list[Event] = []
    errors: list[ReadError] = []
    for item in iter_records(path):
        if isinstance(item, ReadError):
            errors.append(item)
            continue
        event = normalize(item[1], path, item[0])
        if event is not None:
            events.append(event)
    return events, errors


def _write_lines(path: Path, rows: list[dict]) -> Path:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return path


WINDOWS_TEXT = (
    "12/14/2026 02:02:00 PM\nLogName=Security\nEventCode=4625\nEventType=0\nComputerName=ws01.corp.example\n"
    "SourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=7\n"
    "Keywords=Audit Failure\nMessage=An account failed to log on.\n\n"
    "Account For Which Logon Failed:\n\tAccount Name:\t\tdana\n\tAccount Domain:\t\tCORP\n\n"
    "Network Information:\n\tSource Network Address:\t203.0.113.40\n"
)

WINDOWS_XML = (
    "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
    "<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID>"
    "<TimeCreated SystemTime='2026-12-14T14:03:00.000Z'/><EventRecordID>8</EventRecordID>"
    "<Channel>Security</Channel><Computer>ws01.corp.example</Computer></System><EventData>"
    "<Data Name='SubjectUserName'>dana</Data>"
    "<Data Name='NewProcessName'>C:\\Windows\\System32\\whoami.exe</Data>"
    "<Data Name='CommandLine'>whoami /all</Data></EventData></Event>"
)

CLOUDTRAIL = json.dumps(
    {
        "eventVersion": "1.08",
        "eventTime": "2026-12-14T14:04:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.7",
        "userAgent": "aws-cli/2.0",
        "userIdentity": {"type": "IAMUser", "userName": "build", "accountId": "111122223333"},
        "eventID": "11111111-2222-3333-4444-555555555555",
        "recipientAccountId": "111122223333",
    }
)


def test_rows_are_read_as_the_events_in_their_raw_text(tmp_path: Path) -> None:
    path = _write_lines(
        tmp_path / "export.json",
        [
            _row(WINDOWS_TEXT),
            _row(WINDOWS_XML),
            _row(CLOUDTRAIL),
            _row("Dec 14 09:05:00 web01 sshd[4242]: Failed password for root from 203.0.113.9 port 50000 ssh2"),
            {"preview": False, "lastrow": True},
        ],
    )
    events, errors = _events(path)
    assert errors == []
    by_provider = {event.event_provider: event for event in events}
    assert set(by_provider) == {"windows", "aws", "syslog"}
    windows = sorted((e for e in events if e.event_provider == "windows"), key=lambda e: e.event_code or "")
    assert [e.event_code for e in windows] == ["4625", "4688"]
    # The text rendering has no zone; Splunk's _time (09:02 at UTC-5) is 14:02 UTC.
    assert windows[0].event_time == datetime(2026, 12, 14, 14, 2, 0)
    assert windows[0].source_ip == "203.0.113.40"
    assert windows[1].event_time == datetime(2026, 12, 14, 14, 3, 0)
    assert by_provider["aws"].event_time == datetime(2026, 12, 14, 14, 4, 0)
    # The classic syslog line has no year or zone: Splunk's _time decides both.
    assert by_provider["syslog"].event_time == datetime(2026, 12, 14, 14, 2, 0)
    assert by_provider["syslog"].source_ip == "203.0.113.9"


def test_audit_records_of_one_event_are_joined_across_rows(tmp_path: Path) -> None:
    head = (
        "type=SYSCALL msg=audit(1797256920.100:77): arch=c000003e syscall=59 success=yes exit=0 "
        'auid=1000 uid=0 comm="id" exe="/usr/bin/id"'
    )
    path_record = 'type=PATH msg=audit(1797256920.100:77): item=0 name="/usr/bin/id" inode=1 nametype=NORMAL'
    path = _write_lines(tmp_path / "audit.json", [_row(head, None), _row(path_record, None)])
    events, errors = _events(path)
    assert errors == []
    assert {event.event_provider for event in events} == {"auditd"}
    assert len(events) == 2
    assert all(event.event_time == datetime.fromtimestamp(1797256920.1, UTC).replace(tzinfo=None) for event in events)


def test_results_list_from_the_results_endpoint(tmp_path: Path) -> None:
    document = {
        "preview": False,
        "init_offset": 0,
        "messages": [],
        "fields": [{"name": "_raw"}, {"name": "_time"}],
        "results": [
            {"_raw": CLOUDTRAIL, "_time": "2026-12-14T14:04:00.000+00:00", "sourcetype": "aws:cloudtrail"},
        ],
    }
    path = tmp_path / "results.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    events, errors = _events(path)
    assert errors == []
    assert [event.event_provider for event in events] == ["aws"]


def test_rows_without_raw_text_stay_unread(tmp_path: Path) -> None:
    # A table of search fields has no event behind it and, here, no time either.
    path = _write_lines(
        tmp_path / "table.json",
        [_row(None, None, ActorIpAddress="203.0.113.5", LogonError="InvalidUserNameOrPassword")] * 2,
    )
    events, errors = _events(path)
    assert events == []
    assert errors == []


def test_unknown_raw_text_is_reported(tmp_path: Path) -> None:
    path = _write_lines(tmp_path / "odd.json", [_row("just some words with no known shape")])
    events, errors = _events(path)
    assert events == []
    assert [error.error for error in errors] == ["splunk_raw_unrecognized"]


def test_a_record_with_its_own_result_field_is_not_unwrapped(tmp_path: Path) -> None:
    # Only an object made of Splunk's export keys is a row; other records keep their shape.
    record = json.loads(CLOUDTRAIL)
    record["result"] = {"_raw": "Dec 14 09:05:00 web01 sshd[1]: Accepted password for x from 203.0.113.9 port 1 ssh2"}
    path = _write_lines(tmp_path / "trail.json", [record, record])
    events, errors = _events(path)
    assert errors == []
    assert [event.event_provider for event in events] == ["aws", "aws"]
