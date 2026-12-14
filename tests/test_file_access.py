"""Sigma's file_access category, from Kernel-File ETW events and Security 4663.

Every event here is invented: hosts, users and paths are made up.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
_LOGIN_DATA = "\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data"
_CHROME = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"


def _xml(code: int, host: str, provider: str, channel: str, fields: dict[str, str]) -> str:
    data = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in fields.items())
    return (
        f"<Event {_NS}><System><Provider Name='{provider}'/><EventID>{code}</EventID>"
        f"<TimeCreated SystemTime='2026-12-07T18:00:00.000Z'/>"
        f"<Channel>{channel}</Channel><Computer>{host}.corp.example.com</Computer></System>"
        f"<EventData>{data}</EventData></Event>"
    )


def _kernel(code: int, host: str, fields: dict[str, str]) -> str:
    return _xml(code, host, "Microsoft-Windows-Kernel-File", "Microsoft-Windows-Kernel-File/Analytic", fields)


def _security(host: str, fields: dict[str, str]) -> str:
    return _xml(4663, host, "Microsoft-Windows-Security-Auditing", "Security", fields)


XML = (
    "<Events>"
    # A program in a user folder opens the browser's saved passwords.
    + _kernel(
        12, "ws01", {"FileName": f"C:\\Users\\pat{_LOGIN_DATA}", "Image": "C:\\Users\\pat\\AppData\\Local\\Temp\\u.exe"}
    )
    # The browser itself opens the same file.
    + _kernel(12, "ws02", {"FileName": f"C:\\Users\\pat{_LOGIN_DATA}", "Image": _CHROME})
    # The provider alone names no program.
    + _kernel(12, "ws03", {"FileName": f"\\Device\\HarddiskVolume3\\Users\\lee{_LOGIN_DATA}"})
    # A name being removed is not an access.
    + _kernel(11, "ws04", {"FileName": f"C:\\Users\\kim{_LOGIN_DATA}", "Image": "C:\\Tools\\x.exe"})
    # An audited read of the file from a tool, and a registry key with a similar name.
    + _security(
        "ws05",
        {"ObjectType": "File", "ObjectName": f"C:\\Users\\ana{_LOGIN_DATA}", "ProcessName": "C:\\Tools\\x.exe"},
    )
    + _security(
        "ws06",
        {
            "ObjectType": "Key",
            "ObjectName": f"\\REGISTRY\\USER\\S-1-5-21-1{_LOGIN_DATA}",
            "ProcessName": "C:\\Tools\\x.exe",
        },
    )
    + "</Events>"
)

FLAT = [
    # The same open written flat by a collector, with its program.
    {
        "EventID": 30,
        "Channel": "Microsoft-Windows-Kernel-File/Analytic",
        "TimeGenerated": "2026-12-07T18:05:00Z",
        "Computer": "ws07.corp.example.com",
        "FileName": f"C:\\Users\\bo{_LOGIN_DATA}",
        "ProcessName": "C:\\Users\\bo\\Downloads\\helper.exe",
    },
]


def _elastic(host: str, executable: str) -> dict[str, Any]:
    name = executable.rsplit("\\", 1)[-1]
    return {
        "@timestamp": "2026-12-07T18:10:00.000Z",
        "event": {"code": "4663", "dataset": "system.security", "kind": "event"},
        "host": {"name": f"{host}.corp.example.com"},
        "process": {"name": name, "executable": executable},
        "winlog": {
            "channel": "Security",
            "event_id": 4663,
            "provider_name": "Microsoft-Windows-Security-Auditing",
            "event_data": {
                "ObjectType": "File",
                "ObjectName": f"C:\\Users\\dee{_LOGIN_DATA}",
                "ProcessName": executable,
            },
        },
    }


ELASTIC = [_elastic("ws08", _CHROME), _elastic("ws09", "C:\\Users\\dee\\AppData\\Roaming\\s.exe")]


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("file_access")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.xml").write_text(XML, encoding="utf-8")
    (logs / "flat.json").write_text("".join(json.dumps(row) + "\n" for row in FLAT), encoding="utf-8")
    (logs / "winlogbeat.ndjson").write_text("".join(json.dumps(row) + "\n" for row in ELASTIC), encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


FILE_ACCESS = {"product": "windows", "category": "file_access"}
# Written the way community file access rules are: the file by FileName, programs
# left out by folder through Image.
BROWSER_PASSWORDS = {
    "selection": {"FileName|endswith": _LOGIN_DATA},
    "filter_main_folders": {"Image|startswith": ["C:\\Program Files\\", "C:\\Program Files (x86)\\"]},
    "condition": "selection and not 1 of filter_main_*",
}


def _hosts(store: CaseStore, logsource: dict[str, Any], detection: dict[str, Any]) -> list[str]:
    compiled = compile_rule({"title": "file access", "logsource": logsource, "detection": detection})
    assert compiled.unknown_fields == []
    rows = store.execute(f"SELECT host_name FROM events_deduped WHERE {compiled.where_sql}", compiled.params).fetchall()
    return sorted(str(row[0]).split(".")[0] for row in rows)


def test_file_access_rule_reads_both_sources(case: CaseStore) -> None:
    # ws02 and ws08 are the browser; ws04 is a delete and ws06 a registry key. ws03 names
    # no program, so the folder filter cannot clear it.
    assert _hosts(case, FILE_ACCESS, BROWSER_PASSWORDS) == ["ws01", "ws03", "ws05", "ws07", "ws09"]


def test_kernel_file_events_keep_the_file_apart_from_the_program(case: CaseStore) -> None:
    rows = case.execute(
        "SELECT host_name, log_service, event_category, process_name, file_path FROM events "
        "WHERE log_service = 'kernel-file' ORDER BY host_name"
    ).fetchall()
    by_host = {str(row[0]).split(".")[0]: row[1:] for row in rows}
    assert set(by_host) == {"ws01", "ws02", "ws03", "ws04", "ws07"}
    assert all(row[1] == "file" for row in by_host.values())
    assert by_host["ws03"][2] is None
    assert by_host["ws03"][3].endswith(_LOGIN_DATA)
    assert by_host["ws07"][2] == "C:\\Users\\bo\\Downloads\\helper.exe"


def test_shipped_4663_gets_the_file_and_the_full_program_path(case: CaseStore) -> None:
    rows = case.execute(
        "SELECT process_name, file_path FROM events WHERE event_code = '4663' AND event_provider = 'elastic' "
        "ORDER BY host_name"
    ).fetchall()
    assert rows[0] == (_CHROME, f"C:\\Users\\dee{_LOGIN_DATA}")
    assert rows[1][0] == "C:\\Users\\dee\\AppData\\Roaming\\s.exe"


def test_filename_also_reads_object_name_in_a_security_rule(case: CaseStore) -> None:
    found = _hosts(
        case,
        {"product": "windows", "service": "security"},
        {
            "selection": {"EventID": 4663, "ObjectType": "File", "FileName|endswith": _LOGIN_DATA},
            "condition": "selection",
        },
    )
    assert found == ["ws05", "ws08", "ws09"]


def test_file_access_is_windows_only() -> None:
    with pytest.raises(RuleError, match="unsupported log source linux/file_access"):
        compile_rule(
            {
                "title": "file access",
                "logsource": {"product": "linux", "category": "file_access"},
                "detection": {"selection": {"FileName|contains": "x"}, "condition": "selection"},
            }
        )


def test_category_alone_is_enough() -> None:
    compiled = compile_rule(
        {
            "title": "file access",
            "logsource": {"category": "file_access"},
            "detection": {"selection": {"FileName|contains": "\\Vault\\"}, "condition": "selection"},
        }
    )
    assert "kernel-file" in compiled.where_sql
