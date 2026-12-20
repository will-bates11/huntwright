"""Sysmon for Linux events and the Linux Sigma categories that read them.

Every event here is invented: hosts, users, paths and commands are made up, and
addresses are documentation ranges.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from huntwright.detect.sigma import RuleError, compile_rule
from huntwright.ingest.read import parse_event_xml
from huntwright.ingest.run import ingest_paths
from huntwright.schema import windows_service
from huntwright.store import CaseStore

_LINUX = "Linux-Sysmon/Operational"


def _event(host: str, provider: str, channel: str, code: int, data: dict[str, str], quote: str = "'") -> str:
    body = "".join(f"<Data Name={quote}{name}{quote}>{value}</Data>" for name, value in data.items())
    return (
        f"<Event><System><Provider Name={quote}{provider}{quote}/><EventID>{code}</EventID>"
        f"<TimeCreated SystemTime={quote}2026-12-07T19:00:00.000Z{quote}/><Channel>{channel}</Channel>"
        f"<Computer>{host}</Computer></System><EventData>{body}</EventData></Event>"
    )


def _linux(host: str, code: int, data: dict[str, str], quote: str = "'") -> str:
    return _event(host, "Linux-Sysmon", _LINUX, code, data, quote)


XML = (
    "<Events>"
    + _linux(
        "lnx01",
        1,
        {
            "Image": "/usr/bin/base64",
            "CommandLine": "base64 -d /tmp/stage.b64",
            "CurrentDirectory": "/tmp",
            "User": "root",
            "ParentImage": "/bin/bash",
            "ParentCommandLine": "bash -i",
        },
    )
    + _linux(
        "lnx02",
        3,
        {
            "Image": "/usr/bin/curl",
            "User": "app",
            "Protocol": "tcp",
            "Initiated": "true",
            "SourceIp": "192.0.2.15",
            "DestinationIp": "203.0.113.10",
            "DestinationHostname": "relay.example.com",
            "DestinationPort": "4444",
        },
    )
    + _linux(
        "lnx03",
        11,
        {"Image": "/usr/bin/touch", "TargetFilename": "/etc/systemd/system/update-check.service", "User": "root"},
    )
    + _linux("lnx04", 5, {"Image": "/usr/bin/base64", "User": "root"})
    + _event(
        "ws21.corp.example.com",
        "Microsoft-Windows-Sysmon",
        "Microsoft-Windows-Sysmon/Operational",
        1,
        {"Image": "C:\\Windows\\System32\\whoami.exe", "CommandLine": "whoami", "User": "CORP\\alex"},
    )
    + "</Events>"
)

SYSLOG = [
    {
        "TimeGenerated": "2026-12-07T19:00:01Z",
        "Computer": "lnx05",
        "Facility": "user",
        "SeverityLevel": "info",
        "ProcessName": "sysmon",
        "ProcessID": 812,
        "SyslogMessage": _linux(
            "lnx05", 1, {"Image": "/usr/bin/whoami", "CommandLine": "whoami", "User": "app"}, quote='"'
        ),
    },
    {
        "TimeGenerated": "2026-12-07T19:00:02Z",
        "Computer": "lnx07",
        "Facility": "auth",
        "SeverityLevel": "info",
        "ProcessName": "sshd",
        "ProcessID": 901,
        "SyslogMessage": "Accepted publickey for app from 198.51.100.7 port 50122 ssh2",
    },
    {
        "TimeGenerated": "2026-12-07T19:00:03Z",
        "Computer": "lnx08",
        "Facility": "user",
        "SeverityLevel": "info",
        "ProcessName": "sysmon",
        "ProcessID": 812,
        "SyslogMessage": '<Event><System><Provider Name="Linux-Sysmon"/><EventID>1',
    },
]

ELASTIC = {
    "@timestamp": "2026-12-07T19:00:04Z",
    "event": {"dataset": "sysmon_linux.log", "code": "1", "category": ["process"], "type": ["start"]},
    "host": {"name": "lnx06"},
    "process": {"name": "id", "executable": "/usr/bin/id", "command_line": "id"},
    "winlog": {"channel": _LINUX},
}


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("linux")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.xml").write_text(XML, encoding="utf-8")
    (logs / "Syslog.json").write_text(json.dumps(SYSLOG), encoding="utf-8")
    (logs / "sysmon_linux.ndjson").write_text(json.dumps(ELASTIC) + "\n", encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


def _hosts(store: CaseStore, logsource: dict[str, Any], detection: dict[str, Any]) -> list[str]:
    compiled = compile_rule({"title": "source", "logsource": logsource, "detection": detection})
    assert compiled.unknown_fields == []
    rows = store.execute(f"SELECT host_name FROM events_deduped WHERE {compiled.where_sql}", compiled.params).fetchall()
    return sorted(str(row[0]).split(".")[0] for row in rows)


def test_linux_sysmon_is_stored_as_a_linux_log(case: CaseStore) -> None:
    rows = {
        str(row[0]).split(".")[0]: tuple(row[1:])
        for row in case.execute(
            "SELECT host_name, log_product, log_service, event_category, cloud_provider FROM events"
        ).fetchall()
    }
    assert rows["lnx01"] == ("linux", "sysmon", "process", None)
    assert rows["lnx02"] == ("linux", "sysmon", "network", None)
    assert rows["lnx03"] == ("linux", "sysmon", "file", None)
    assert rows["lnx05"] == ("linux", "sysmon", "process", None)
    assert rows["lnx06"][:2] == ("linux", "sysmon")
    assert rows["ws21"][:2] == ("windows", "sysmon")
    # A Windows host's event says nothing about which cloud, if any, the host runs in.
    assert rows["ws21"][3] is None
    # A syslog record from another program is read as a syslog line: sshd's goes to auth,
    # as auth.log holds it. One whose Sysmon event cannot be read stays syslog.
    assert rows["lnx07"][:2] == ("linux", "auth")
    assert rows["lnx08"][:2] == ("linux", "syslog")


def test_syslog_record_takes_the_process_from_the_event(case: CaseStore) -> None:
    row = case.execute(
        "SELECT process_name, process_command_line, user_name FROM events WHERE host_name = 'lnx05'"
    ).fetchone()
    # The collector's ProcessName names the sysmon daemon, not the process that ran.
    assert row == ("/usr/bin/whoami", "whoami", "app")


def test_unreadable_syslog_event_keeps_its_message(case: CaseStore) -> None:
    row = case.execute("SELECT message FROM events WHERE host_name = 'lnx08'").fetchone()
    assert row is not None
    assert "Linux-Sysmon" in str(row[0])


@pytest.mark.parametrize(
    ("category", "detection", "hosts"),
    [
        (
            "process_creation",
            {
                "s": {
                    "Image|endswith": "/base64",
                    "CommandLine|contains": " -d ",
                    "ParentImage": "/bin/bash",
                    "ParentCommandLine|contains": "-i",
                    "CurrentDirectory": "/tmp",
                    "User": "root",
                }
            },
            ["lnx01"],
        ),
        # Process creations from the XML export, Sentinel's Syslog table and Elastic;
        # neither the Windows creation nor the Linux process exit.
        ("process_creation", {"s": {"EventID": 1}}, ["lnx01", "lnx05", "lnx06"]),
        (
            "network_connection",
            {
                "s": {
                    "Image|endswith": "/curl",
                    "Initiated": "true",
                    "DestinationIp|startswith": "203.0.113.",
                    "DestinationPort": 4444,
                    "DestinationHostname|endswith": ".example.com",
                }
            },
            ["lnx02"],
        ),
        ("file_event", {"s": {"TargetFilename|startswith": "/etc/systemd/system/"}}, ["lnx03"]),
    ],
)
def test_linux_category_selects_only_its_events(
    case: CaseStore, category: str, detection: dict[str, Any], hosts: list[str]
) -> None:
    logsource = {"product": "linux", "category": category}
    assert _hosts(case, logsource, {**detection, "condition": "s"}) == hosts


def test_windows_rules_do_not_read_linux_events(case: CaseStore) -> None:
    logsource = {"product": "windows", "category": "process_creation"}
    assert _hosts(case, logsource, {"s": {"EventID": 1}, "condition": "s"}) == ["ws21"]


def test_rule_without_a_product_reads_both(case: CaseStore) -> None:
    found = _hosts(case, {"category": "process_creation"}, {"s": {"EventID": 1}, "condition": "s"})
    assert found == ["lnx01", "lnx05", "lnx06", "ws21"]


def test_linux_category_without_a_source_is_refused() -> None:
    rule = {
        "title": "unsupported",
        "logsource": {"product": "linux", "category": "process_access"},
        "detection": {"s": {"TargetImage|endswith": "/sshd"}, "condition": "s"},
    }
    with pytest.raises(RuleError, match="unsupported log source linux/process_access"):
        compile_rule(rule)


def test_linux_channel_is_not_a_windows_log() -> None:
    assert windows_service(_LINUX) is None
    assert windows_service("Microsoft-Windows-Sysmon/Operational") == "sysmon"


def test_event_xml_with_a_dtd_is_not_read() -> None:
    raw = b'<!DOCTYPE x [<!ENTITY a "b">]><Event><System><EventID>1</EventID></System></Event>'
    assert parse_event_xml(raw) is None
    assert parse_event_xml(b"<Event><System><EventID>1</EventID></System></Event>") == {
        "EventID": "1",
        # Present even when the event names no log, so it is still read as a Windows event.
        "Channel": "",
        "EventData": "<EventData></EventData>",
    }
