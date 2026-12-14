"""Security log and other Windows fields that community Sigma rules check.

Every event here is invented: hosts, users and paths are made up, addresses are
documentation ranges and the password is split so it never appears whole in the source.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'
_SECRET = "Synth" + "Value9x"


def _xml(code: int, minute: int, fields: dict[str, str], channel: str = "Security", keywords: str = "") -> str:
    data = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in fields.items())
    system_keywords = f"<Keywords>{keywords}</Keywords>" if keywords else ""
    return (
        f"<Event {_NS}><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{code}</EventID>"
        f"{system_keywords}<TimeCreated SystemTime='2026-12-07T18:{minute:02d}:00.000Z'/>"
        f"<Channel>{channel}</Channel><Computer>dc{minute:02d}.corp.example.com</Computer></System>"
        f"<EventData>{data}</EventData></Event>"
    )


SECURITY_XML = (
    "<Events>"
    # A service ticket asked for with RC4, and one with AES.
    + _xml(
        4769,
        1,
        {"ServiceName": "sql-svc", "TicketEncryptionType": "0x17", "TicketOptions": "0x40810000", "Status": "0x0"},
    )
    + _xml(
        4769,
        2,
        {"ServiceName": "sql-svc", "TicketEncryptionType": "0x12", "TicketOptions": "0x40810000", "Status": "0x0"},
    )
    # A logon ticket without pre-authentication.
    + _xml(
        4768, 3, {"TargetUserName": "legacy-app", "TicketEncryptionType": "0x17", "PreAuthType": "0", "Status": "0x0"}
    )
    # A scheduled task that runs from a user folder with a password on its command line.
    + _xml(
        4698,
        4,
        {
            "TaskName": "\\Updater",
            "TaskContent": (
                "&lt;Task&gt;&lt;Exec&gt;&lt;Command&gt;C:\\Users\\pat\\AppData\\Local\\u.exe&lt;/Command&gt;"
                f"&lt;Arguments&gt;net use \\\\files.corp.example.com\\share {_SECRET} /user:pat&lt;/Arguments&gt;"
                "&lt;/Exec&gt;&lt;/Task&gt;"
            ),
        },
    )
    # A privileged service call that failed, marked by the audit failure keyword.
    + _xml(
        4673,
        5,
        {"Service": "LsaRegisterLogonProcess()", "PrivilegeList": "SeTcbPrivilege", "ProcessName": "C:\\Tools\\x.exe"},
        keywords="0x8010000000000000",
    )
    # An outbound Kerberos connection from a program that is not the system.
    + _xml(
        5156,
        6,
        {
            "Application": "\\device\\harddiskvolume3\\tools\\rubeus.exe",
            "DestAddress": "192.0.2.5",
            "DestPort": "88",
            "Direction": "%%14593",
        },
    )
    + _xml(
        5156,
        7,
        {"Application": "System", "DestAddress": "192.0.2.5", "DestPort": "88", "Direction": "%%14593"},
    )
    + "</Events>"
)

FLAT = [
    # A file downloaded from a file sharing site, with its Zone.Identifier stream.
    {
        "EventID": 15,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeGenerated": "2026-12-07T18:10:00Z",
        "Computer": "ws10.corp.example.com",
        "TargetFilename": "C:\\Users\\pat\\Downloads\\invoice.zip:Zone.Identifier",
        "Contents": "[ZoneTransfer]  ZoneId=3  HostUrl=https://files.example.com/invoice.zip",
    },
    # A PowerShell module log entry whose payload binds a password.
    {
        "EventID": 4103,
        "Channel": "Microsoft-Windows-PowerShell/Operational",
        "TimeGenerated": "2026-12-07T18:12:00Z",
        "Computer": "ws12.corp.example.com",
        "Payload": (
            'CommandInvocation(Invoke-Example): "Invoke-Example"\n'
            'ParameterBinding(New-Object): name="ArgumentList"; value="Invoke-Example -Identity '
            f'\\"corp\\\\pat\\" -Password \\"{_SECRET}!\\" -Force"'
        ),
    },
    # An installer message in the Application log.
    {
        "EventID": 1033,
        "Channel": "Application",
        "Provider_Name": "MsiInstaller",
        "TimeGenerated": "2026-12-07T18:11:00Z",
        "Computer": "ws11.corp.example.com",
        "Message": "Windows Installer installed the product. Product Name: ExampleRemoteAgent.",
    },
]


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("security")
    logs = root / "logs"
    logs.mkdir()
    (logs / "security.xml").write_text(SECURITY_XML, encoding="utf-8")
    (logs / "flat.json").write_text("".join(json.dumps(row) + "\n" for row in FLAT), encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


def _hosts(store: CaseStore, logsource: dict[str, Any], detection: dict[str, Any]) -> list[str]:
    compiled = compile_rule({"title": "security field", "logsource": logsource, "detection": detection})
    assert compiled.unknown_fields == []
    rows = store.execute(f"SELECT host_name FROM events_deduped WHERE {compiled.where_sql}", compiled.params).fetchall()
    return sorted(str(row[0]) for row in rows)


SECURITY = {"product": "windows", "service": "security"}


def test_kerberos_ticket_fields(case: CaseStore) -> None:
    rc4 = _hosts(
        case,
        SECURITY,
        {
            "selection": {"EventID": 4769, "TicketEncryptionType": "0x17", "Status": "0x0"},
            "filter": {"ServiceName|endswith": "$"},
            "condition": "selection and not filter",
        },
    )
    asrep = _hosts(
        case,
        SECURITY,
        {"selection": {"EventID": 4768, "TicketEncryptionType": "0x17", "PreAuthType": 0}, "condition": "selection"},
    )
    options = _hosts(case, SECURITY, {"selection": {"TicketOptions": "0x40810000"}, "condition": "selection"})
    assert rc4 == ["dc01.corp.example.com"]
    assert asrep == ["dc03.corp.example.com"]
    assert options == ["dc01.corp.example.com", "dc02.corp.example.com"]


def test_scheduled_task_content_is_searched_and_its_password_masked(case: CaseStore) -> None:
    found = _hosts(
        case,
        SECURITY,
        {"selection": {"EventID": 4698, "TaskContent|contains": "\\AppData\\Local\\"}, "condition": "selection"},
    )
    assert found == ["dc04.corp.example.com"]
    stored = case.execute("SELECT extra FROM events WHERE event_code = '4698'").fetchone()
    assert stored is not None
    assert "TaskContent" in json.loads(stored[0])
    assert _SECRET not in stored[0]


def test_privilege_service_and_system_keywords(case: CaseStore) -> None:
    found = _hosts(
        case,
        SECURITY,
        {
            "selection": {
                "EventID": 4673,
                "Service": "LsaRegisterLogonProcess()",
                "Keywords": "0x8010000000000000",
                "PrivilegeList|contains": "SeTcbPrivilege",
            },
            "condition": "selection",
        },
    )
    assert found == ["dc05.corp.example.com"]


def test_filtering_platform_connection_fields(case: CaseStore) -> None:
    found = _hosts(
        case,
        SECURITY,
        {
            "selection": {"EventID": 5156, "DestPort": 88},
            "filter_main_system": {"Application": "System"},
            "condition": "selection and not 1 of filter_main_*",
        },
    )
    assert found == ["dc06.corp.example.com"]
    address = _hosts(case, SECURITY, {"selection": {"DestAddress": "192.0.2.5"}, "condition": "selection"})
    assert address == ["dc06.corp.example.com", "dc07.corp.example.com"]


def test_stream_contents_and_application_message(case: CaseStore) -> None:
    stream = _hosts(
        case,
        {"product": "windows", "category": "create_stream_hash"},
        {"selection": {"Contents|contains": "HostUrl=https://files.example.com/"}, "condition": "selection"},
    )
    installer = _hosts(
        case,
        {"product": "windows", "service": "application"},
        {
            "selection": {"Provider_Name": "MsiInstaller", "Message|contains": "ExampleRemoteAgent"},
            "condition": "selection",
        },
    )
    assert stream == ["ws10.corp.example.com"]
    assert installer == ["ws11.corp.example.com"]


def test_a_crowded_record_keeps_the_earlier_fields(tmp_path: Path) -> None:
    # Values past the record's total drop whole fields, latest listed first, so the
    # fields older rules rely on outlast the ones added for the long tail.
    record: dict[str, Any] = {
        "EventID": 4688,
        "Channel": "Security",
        "TimeGenerated": "2026-12-07T18:20:00Z",
        "Computer": "ws20.corp.example.com",
        "SubjectUserName": "pat",
        "ParentProcessName": "C:\\Windows\\explorer.exe",
        "TokenElevationType": "%%1936",
    }
    for name in ("TemplateContent", "NewTemplateContent", "Properties", "AdditionalInfo", "Contents", "Destination"):
        record[name] = name[0] * 990
    for name in ("ObjectDN", "ObjectServer", "ObjectValueName", "AuditPolicyChanges", "FilterName"):
        record[name] = name[0] * 990
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "crowded.json").write_text(json.dumps(record) + "\n", encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        row = store.execute("SELECT extra FROM events").fetchone()
    assert row is not None
    extra = json.loads(row[0])
    assert extra["SubjectUserName"] == "pat"
    assert "Destination" not in extra
    assert len(row[0]) <= 8000


def test_module_log_payload_is_searched_and_its_password_masked(case: CaseStore) -> None:
    found = _hosts(
        case,
        {"product": "windows", "category": "ps_module"},
        {"selection": {"Payload|contains": "Invoke-Example"}, "condition": "selection"},
    )
    assert found == ["ws12.corp.example.com"]
    stored = case.execute("SELECT extra FROM events WHERE event_code = '4103'").fetchone()
    assert stored is not None
    assert "Payload" in json.loads(stored[0]) or "payload" in json.loads(stored[0])
    assert _SECRET not in stored[0]
