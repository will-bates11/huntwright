"""System, Application, Defender and other Windows logs reach the Sigma rules written for them.

All events here are invented: hosts and paths are made up, addresses are documentation
ranges.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.ingest.read import iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.models import COMMAND_LINE_LIMIT
from tracewright.redact import redact_command_line, redact_text
from tracewright.schema import windows_service
from tracewright.store import CaseStore

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def _xml(provider: str, code: int, channel: str, when: str, body: str, computer: str = "ws01.corp.example.com") -> str:
    return (
        f"<Event {_NS}><System><Provider Name='{provider}'/><EventID>{code}</EventID>"
        f"<TimeCreated SystemTime='{when}'/><Channel>{channel}</Channel>"
        f"<Computer>{computer}</Computer></System>{body}</Event>"
    )


EVENTS_XML = (
    "<Events>"
    + "".join(
        [
            # A service installed from a user's temp folder.
            _xml(
                "Service Control Manager",
                7045,
                "System",
                "2026-12-07T10:00:00.000Z",
                "<EventData><Data Name='ServiceName'>updater</Data>"
                "<Data Name='ImagePath'>C:\\Users\\pat\\AppData\\Local\\Temp\\svc.exe</Data>"
                "<Data Name='ServiceType'>user mode service</Data><Data Name='StartType'>auto start</Data>"
                "<Data Name='AccountName'>LocalSystem</Data></EventData>",
            ),
            # An ordinary service state change, which the rule must not match.
            _xml(
                "Service Control Manager",
                7036,
                "System",
                "2026-12-07T10:01:00.000Z",
                "<EventData><Data Name='param1'>Print Spooler</Data><Data Name='param2'>running</Data></EventData>",
            ),
            # The System log cleared. UserData names the cleared log in its own Channel.
            _xml(
                "Microsoft-Windows-Eventlog",
                104,
                "System",
                "2026-12-07T10:02:00.000Z",
                "<UserData><LogFileCleared><SubjectUserName>pat</SubjectUserName>"
                "<Channel>Application</Channel></LogFileCleared></UserData>",
            ),
            # A classic Application provider with unnamed Data values.
            _xml(
                "ESENT",
                325,
                "Application",
                "2026-12-07T10:03:00.000Z",
                "<EventData><Data>NTDS</Data><Data>1</Data><Data>C:\\Staging\\ntds.dit</Data></EventData>",
            ),
            # Defender names its fields with spaces.
            _xml(
                "Microsoft-Windows-Windows Defender",
                5007,
                "Microsoft-Windows-Windows Defender/Operational",
                "2026-12-07T10:04:00.000Z",
                "<EventData><Data Name='Product Name'>Microsoft Defender Antivirus</Data>"
                "<Data Name='Old Value'></Data>"
                "<Data Name='New Value'>HKLM\\SOFTWARE\\Microsoft\\Windows Defender"
                "\\Exclusions\\Paths\\C:\\Staging = 0x0</Data></EventData>",
            ),
            _xml(
                "Microsoft-Windows-Windows Defender",
                5001,
                "Microsoft-Windows-Windows Defender/Operational",
                "2026-12-07T10:05:00.000Z",
                "<EventData><Data Name='Feature Name'>%%886</Data><Data Name='Reason'>%%892</Data></EventData>",
            ),
            # A log Sigma has a service name for, besides the three above.
            _xml(
                "Microsoft-Windows-Bits-Client",
                16403,
                "Microsoft-Windows-Bits-Client/Operational",
                "2026-12-07T10:06:00.000Z",
                "<EventData><Data Name='RemoteName'>https://files.example.com/a.zip</Data></EventData>",
            ),
        ]
    )
    + "</Events>"
)

FLAT_DEFENDER = {
    "EventTime": "2026-12-07 11:00:00",
    "Hostname": "ws02.corp.example.com",
    "EventID": 5007,
    "SourceName": "Microsoft-Windows-Windows Defender",
    "Channel": "Microsoft-Windows-Windows Defender/Operational",
    "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Extensions\\ps1 = 0x0",
}

ELASTIC_SYSTEM = {
    "@timestamp": "2026-12-07T12:00:00.000Z",
    "event": {"code": "7045", "dataset": "system.system", "kind": "event"},
    "host": {"name": "ws03.corp.example.com"},
    "winlog": {
        "channel": "System",
        "event_id": 7045,
        "provider_name": "Service Control Manager",
        "event_data": {
            "ServiceName": "helper",
            "ImagePath": "C:\\Users\\Public\\Temp\\helper.exe",
            "StartType": "demand start",
        },
    },
}

ELASTIC_APPLICATION = {
    "@timestamp": "2026-12-07T12:01:00.000Z",
    "event": {"code": "325", "dataset": "system.application", "kind": "event"},
    "host": {"name": "ws03.corp.example.com"},
    "winlog": {
        "channel": "Application",
        "event_id": 325,
        "provider_name": "ESENT",
        "event_data": {"param1": "NTDS", "param2": "1", "param3": "D:\\Copy\\ntds.dit"},
    },
}

SENTINEL_EVENT = {
    "TimeGenerated": "2026-12-07T13:00:00Z",
    "Computer": "ws04.corp.example.com",
    "EventLog": "System",
    "Source": "Service Control Manager",
    "EventID": 7045,
    "EventData": (
        '<DataItem><EventData><Data Name="ServiceName">tool</Data>'
        '<Data Name="ImagePath">C:\\Windows\\Temp\\tool.exe</Data></EventData></DataItem>'
    ),
}


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("windows-logs")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.xml").write_text(EVENTS_XML, encoding="utf-8")
    (logs / "nxlog.json").write_text(json.dumps(FLAT_DEFENDER) + "\n", encoding="utf-8")
    elastic = [ELASTIC_SYSTEM, ELASTIC_APPLICATION]
    (logs / "winlogbeat.ndjson").write_text("".join(json.dumps(row) + "\n" for row in elastic), encoding="utf-8")
    sentinel = logs / "sentinel"
    sentinel.mkdir()
    (sentinel / "Event.json").write_text(json.dumps(SENTINEL_EVENT) + "\n", encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


def _hosts(store: CaseStore, logsource: dict[str, Any], detection: dict[str, Any]) -> list[tuple[str, str]]:
    compiled = compile_rule({"title": "windows log", "logsource": logsource, "detection": detection})
    rows = store.execute(
        f"SELECT host_name, event_code FROM events_deduped WHERE {compiled.where_sql}", compiled.params
    ).fetchall()
    return sorted((str(row[0]), str(row[1])) for row in rows)


def test_channels_are_stored_under_their_sigma_service(case: CaseStore) -> None:
    rows = case.execute(
        "SELECT host_name, event_code, log_service FROM events ORDER BY event_time, event_code"
    ).fetchall()
    services = {(str(row[0]), str(row[1])): str(row[2]) for row in rows}
    assert services[("ws01.corp.example.com", "7045")] == "system"
    # The cleared log's own Channel inside UserData does not move the event.
    assert services[("ws01.corp.example.com", "104")] == "system"
    assert services[("ws01.corp.example.com", "325")] == "application"
    assert services[("ws01.corp.example.com", "5007")] == "windefend"
    assert services[("ws01.corp.example.com", "16403")] == "bits-client"
    assert services[("ws02.corp.example.com", "5007")] == "windefend"
    assert services[("ws03.corp.example.com", "7045")] == "system"
    assert services[("ws03.corp.example.com", "325")] == "application"
    assert services[("ws04.corp.example.com", "7045")] == "system"


def test_system_rule_reads_provider_and_service_fields_from_every_format(case: CaseStore) -> None:
    found = _hosts(
        case,
        {"product": "windows", "service": "system"},
        {
            "selection": {
                "Provider_Name": "Service Control Manager",
                "EventID": 7045,
                "ImagePath|contains": "\\Temp\\",
            },
            "condition": "selection",
        },
    )
    assert found == [
        ("ws01.corp.example.com", "7045"),
        ("ws03.corp.example.com", "7045"),
        ("ws04.corp.example.com", "7045"),
    ]


def test_cleared_log_rule_matches_on_provider_and_event_id(case: CaseStore) -> None:
    found = _hosts(
        case,
        {"product": "windows", "service": "system"},
        {"selection": {"Provider_Name": "Microsoft-Windows-Eventlog", "EventID": 104}, "condition": "selection"},
    )
    assert found == [("ws01.corp.example.com", "104")]


def test_application_rule_reads_unnamed_data(case: CaseStore) -> None:
    found = _hosts(
        case,
        {"product": "windows", "service": "application"},
        {"selection": {"Provider_Name": "ESENT", "Data|contains": "ntds.dit"}, "condition": "selection"},
    )
    assert found == [("ws01.corp.example.com", "325"), ("ws03.corp.example.com", "325")]


def test_defender_rules_read_field_names_written_with_spaces(case: CaseStore) -> None:
    exclusions = _hosts(
        case,
        {"product": "windows", "service": "windefend"},
        {
            "selection": {"EventID": 5007, "NewValue|contains": "\\Windows Defender\\Exclusions"},
            "condition": "selection",
        },
    )
    assert exclusions == [("ws01.corp.example.com", "5007"), ("ws02.corp.example.com", "5007")]
    feature = _hosts(
        case,
        {"product": "windows", "service": "windefend"},
        {"selection": {"EventID": 5001, "Feature_Name": "%%886"}, "condition": "selection"},
    )
    assert feature == [("ws01.corp.example.com", "5001")]


def test_a_service_rule_does_not_match_another_log(case: CaseStore) -> None:
    # The same event id under a different service stays out.
    assert (
        _hosts(
            case,
            {"product": "windows", "service": "application"},
            {"selection": {"EventID": 7045}, "condition": "selection"},
        )
        == []
    )


def test_unknown_windows_service_is_still_refused() -> None:
    with pytest.raises(RuleError, match="log source"):
        compile_rule(
            {
                "title": "x",
                "logsource": {"product": "windows", "service": "example"},
                "detection": {"s": {"EventID": 1}, "condition": "s"},
            }
        )


def test_windows_service_lookup() -> None:
    assert windows_service("System") == "system"
    assert windows_service(" microsoft-windows-windows defender/operational ") == "windefend"
    assert windows_service("Microsoft-Windows-Sysmon/Operational") == "sysmon"
    assert windows_service("PowerShellCore/Operational") == "powershell"
    assert windows_service("Microsoft-Windows-Example/Operational") is None
    assert windows_service(None) is None
    assert windows_service(7) is None


def test_xml_reader_keeps_system_fields_over_user_data(tmp_path: Path) -> None:
    path = tmp_path / "one.xml"
    path.write_text(
        _xml(
            "Microsoft-Windows-Eventlog",
            104,
            "System",
            "2026-12-07T10:02:00.000Z",
            "<UserData><LogFileCleared><Channel>Application</Channel><EventID>1</EventID>"
            "<SubjectUserName>pat</SubjectUserName></LogFileCleared></UserData>",
        ),
        encoding="utf-8",
    )
    items = [item for item in iter_records(path) if isinstance(item, tuple)]
    assert len(items) == 1
    record = items[0][1]
    assert record["Channel"] == "System"
    assert record["EventID"] == "104"
    assert record["SubjectUserName"] == "pat"


def test_long_script_block_is_searched_past_its_first_part(tmp_path: Path) -> None:
    # Padding must not push the telling command out of what detections search.
    padding = "# " + "x" * 9000 + "\n"
    script = padding + "Get-LocalUser | Select-Object Name\n"
    record = {
        "EventID": 4104,
        "Channel": "Microsoft-Windows-PowerShell/Operational",
        "TimeGenerated": "2026-12-07T14:00:00Z",
        "Computer": "ws05.corp.example.com",
        "ScriptBlockText": script,
    }
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "ps.json").write_text(json.dumps(record) + "\n", encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        store.rebuild_deduped(force=True)
        found = _hosts(
            store,
            {"product": "windows", "category": "ps_script"},
            {"selection": {"ScriptBlockText|contains": "Get-LocalUser"}, "condition": "selection"},
        )
    assert found == [("ws05.corp.example.com", "4104")]
    assert COMMAND_LINE_LIMIT >= 32767


def test_redaction_stays_fast_on_long_repetitive_input() -> None:
    # Each of these took seconds when a pattern rescanned the rest of the line per match.
    samples = [
        ("net use " * 5000)[:COMMAND_LINE_LIMIT],
        ("net user a " * 4000)[:COMMAND_LINE_LIMIT],
        ("eyJ" * 12000)[:COMMAND_LINE_LIMIT],
    ]
    start = time.perf_counter()
    for sample in samples:
        redact_command_line(sample)
        redact_text(sample)
    assert time.perf_counter() - start < 2.0


def test_net_password_is_still_masked_after_the_scan_limit() -> None:
    # The bounded scan still reaches the password in the usual forms.
    for command in (
        "net use Z: \\\\files.example.com\\share Synth" + "Value9x /user:corp\\pat /persistent:no",
        "net use \\\\files.example.com\\share /persistent:no /user:corp\\pat Synth" + "Value9x",
        "net user pat Synth" + "Value9x /add /domain",
    ):
        assert "Synth" + "Value9x" not in redact_command_line(command).text


def test_module_logging_context_is_kept_past_its_first_lines(tmp_path: Path) -> None:
    # PowerShell's ContextInfo names the script after several header lines.
    header = "".join(f"        Header {n} = {'v' * 40}\n" for n in range(9))
    record = {
        "EventID": 4103,
        "Channel": "Microsoft-Windows-PowerShell/Operational",
        "TimeGenerated": "2026-12-07T15:00:00Z",
        "Computer": "ws06.corp.example.com",
        "ContextInfo": header + "        Script Name = C:\\Tools\\Invoke-Example.ps1\n",
        "Payload": "CommandInvocation(Write-Output)",
    }
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "ps.json").write_text(json.dumps(record) + "\n", encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        store.rebuild_deduped(force=True)
        found = _hosts(
            store,
            {"product": "windows", "category": "ps_module"},
            {"selection": {"ContextInfo|contains": "Invoke-Example.ps1"}, "condition": "selection"},
        )
    assert len(record["ContextInfo"]) > 400
    assert found == [("ws06.corp.example.com", "4103")]


def test_network_stream_and_logon_fields_the_community_rules_check(tmp_path: Path) -> None:
    def sysmon(code: int, minute: int, **fields: Any) -> dict[str, Any]:
        return {
            "EventID": code,
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "TimeGenerated": f"2026-12-07T16:{minute:02d}:00Z",
            "Computer": f"ws{minute:02d}.corp.example.com",
            **fields,
        }

    records = [
        # An outbound remote PowerShell connection, and the same port on loopback.
        sysmon(
            3,
            1,
            Image="C:\\Tools\\client.exe",
            Initiated="true",
            SourceIsIpv6="false",
            SourceIp="192.0.2.10",
            SourcePort=50111,
            DestinationIp="198.51.100.20",
            DestinationPort=5985,
        ),
        sysmon(
            3,
            2,
            Image="C:\\Tools\\client.exe",
            Initiated="true",
            SourceIsIpv6="false",
            SourceIp="127.0.0.1",
            SourcePort=50112,
            DestinationIp="127.0.0.1",
            DestinationPort=5985,
        ),
        # A stream written next to a file, with and without an import hash.
        sysmon(15, 3, TargetFilename="C:\\Users\\pat\\notes.txt:payload.exe", Hash="IMPHASH=1A2B3C4D5E6F"),
        sysmon(15, 4, TargetFilename="C:\\Users\\pat\\notes.txt:Zone.Identifier", Hash="SHA256=ABCDEF"),
        # Explicit credentials used against this machine.
        {
            "EventID": 4648,
            "Channel": "Security",
            "TimeGenerated": "2026-12-07T16:05:00Z",
            "Computer": "ws05.corp.example.com",
            "SubjectUserName": "pat",
            "TargetUserName": "admin-jo",
            "TargetServerName": "localhost",
            "TargetInfo": "localhost",
        },
    ]
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        store.rebuild_deduped(force=True)
        ports = store.execute(
            "SELECT source_ip, source_port FROM events_deduped WHERE event_code = '3' ORDER BY source_port"
        ).fetchall()
        remote = _hosts(
            store,
            {"product": "windows", "category": "network_connection"},
            {
                "selection": {"DestinationPort": 5985, "Initiated": "true", "SourceIsIpv6": "false"},
                "filter_main_localhost": {"SourceIp": ["::1", "127.0.0.1"], "DestinationIp": ["::1", "127.0.0.1"]},
                "condition": "selection and not 1 of filter_main_*",
            },
        )
        by_port = _hosts(
            store,
            {"product": "windows", "category": "network_connection"},
            {"selection": {"SourcePort|gte": 50112}, "condition": "selection"},
        )
        stream = _hosts(
            store,
            {"product": "windows", "category": "create_stream_hash"},
            {"selection": {"Hash|contains": "IMPHASH="}, "condition": "selection"},
        )
        local = _hosts(
            store,
            {"product": "windows", "service": "security"},
            {"selection": {"EventID": 4648, "TargetServerName": "localhost"}, "condition": "selection"},
        )
    assert ports == [("192.0.2.10", 50111), ("127.0.0.1", 50112)]
    assert remote == [("ws01.corp.example.com", "3")]
    assert by_port == [("ws02.corp.example.com", "3")]
    assert stream == [("ws03.corp.example.com", "15")]
    assert local == [("ws05.corp.example.com", "4648")]


def test_keyword_lists_with_modifiers(tmp_path: Path) -> None:
    def event(provider: str, channel: str, minute: int, values: list[str], level: int = 4) -> str:
        body = "".join(f"<Data>{value}</Data>" for value in values)
        return (
            f"<Event {_NS}><System><Provider Name='{provider}'/><EventID>1</EventID><Level>{level}</Level>"
            f"<TimeCreated SystemTime='2026-12-07T17:{minute:02d}:00.000Z'/><Channel>{channel}</Channel>"
            f"<Computer>mx{minute:02d}.corp.example.com</Computer></System><EventData>{body}</EventData></Event>"
        )

    exchange = "MSExchange Management"
    xml = (
        "<Events>"
        # An export written to a web folder, and one written to a normal share.
        + event(
            "MSExchange CmdletLogs",
            exchange,
            1,
            ["New-MailboxExportRequest", '-Mailbox "pat" -FilePath "\\\\localhost\\c$\\inetpub\\a.aspx"'],
        )
        + event(
            "MSExchange CmdletLogs", exchange, 2, ["New-MailboxExportRequest", '-Mailbox "pat" -FilePath "D:\\pst"']
        )
        # The export removed quietly, and a removal that asks first.
        + event("MSExchange CmdletLogs", exchange, 3, ["Remove-MailboxExportRequest", '-Identity "x" -Confirm "False"'])
        + event("MSExchange CmdletLogs", exchange, 4, ["Remove-MailboxExportRequest", '-Identity "x"'])
        # Antivirus findings: a hack tool as a warning, the same name as information,
        # and a longer word that only contains it.
        + event("Example AV", "Application", 5, ["Found HKTL/Example.A in C:\\Tools\\t.exe"], level=3)
        + event("Example AV", "Application", 6, ["Found HKTL/Example.A in C:\\Tools\\t.exe"], level=4)
        + event("Example AV", "Application", 7, ["Found HKTLX in C:\\Tools\\u.exe"], level=3)
        + "</Events>"
    )
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "events.xml").write_text(xml, encoding="utf-8")
    exchange_source = {"product": "windows", "service": "msexchange-management"}
    application = {"product": "windows", "service": "application"}
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        store.rebuild_deduped(force=True)
        export = _hosts(
            store,
            exchange_source,
            {
                "export_command": {"|all": ["New-MailboxExportRequest", " -Mailbox "]},
                "export_params": ['-FilePath "\\\\', ".aspx"],
                "condition": "export_command and export_params",
            },
        )
        removal = _hosts(
            store,
            exchange_source,
            {
                "keywords": {"|all": ["Remove-MailboxExportRequest", " -Identity ", ' -Confirm "False"']},
                "condition": "keywords",
            },
        )
        hack_tool = _hosts(
            store,
            application,
            {
                "keywords_re": {"|re": "\\bHKTL\\b"},
                "filter_optional_information": {"Level": 4},
                "condition": "1 of keywords_* and not 1 of filter_optional_*",
            },
        )
        cased = _hosts(store, application, {"keywords": {"|cased": "hktl"}, "condition": "keywords"})
        either = _hosts(store, application, {"keywords": {"|contains": ["HKTLX", "nothing"]}, "condition": "keywords"})
    assert [host for host, _ in export] == ["mx01.corp.example.com"]
    assert [host for host, _ in removal] == ["mx03.corp.example.com"]
    assert [host for host, _ in hack_tool] == ["mx05.corp.example.com"]
    assert cased == []
    assert [host for host, _ in either] == ["mx07.corp.example.com"]


@pytest.mark.parametrize(
    ("selection", "message"),
    [
        ({"|startswith": "x"}, "not supported on keywords"),
        ({"|fieldref": "Image"}, "not supported on keywords"),
        ({"|all|i": ["x"]}, "only to re"),
        ({"|all": []}, "no values"),
        ({"|all": [None]}, "null"),
        ({"|all": [True]}, "text or numbers"),
        ({"": "x"}, "empty field name"),
        ({"|re": "(?<=a)b"}, "lookaround"),
        ({"|all": ["x"] * 513}, "more than 512"),
    ],
)
def test_bad_keyword_lists_are_refused(selection: dict[str, Any], message: str) -> None:
    rule = {
        "title": "keywords",
        "logsource": {"product": "windows", "service": "application"},
        "detection": {"keywords": selection, "condition": "keywords"},
    }
    with pytest.raises(RuleError, match=message):
        compile_rule(rule)
