"""Remote desktop sign-ins and remote service starts from a machine that already has an
alert (TW-LATERAL-002).

Each case has a look-alike that must stay quiet: the same sign-in with no alert behind it,
a network sign-in with no new service, a service created long after, and the accounts a
remote sign-in says nothing about. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 9, 0, 0)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SOURCE = "WKS01.corp.example"
TARGET = "FS02.corp.example"
SOURCE_IP = "192.0.2.15"
POWERSHELL = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"


def _flat(code: int, when: datetime, channel: str, host: str, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "EventID": code,
        "Channel": channel,
        "Hostname": host,
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
    }
    if channel == SYSMON:
        record["UtcTime"] = when.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    record.update(fields)
    return record


def _suspect_start(when: datetime = DAY) -> dict[str, Any]:
    command = "powershell Invoke-Mimikatz -Command '\"sekurlsa::logonpasswords\"'"
    return _flat(1, when, SYSMON, SOURCE, Image=POWERSHELL, CommandLine=command, User="CORP\\alee")


def _logon(when: datetime, logon_type: int, user: str = "alee", **fields: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "TargetUserName": user,
        "TargetDomainName": "CORP",
        "LogonType": logon_type,
        "IpAddress": SOURCE_IP,
    }
    values.update(fields)
    return _flat(4624, when, "Security", TARGET, **values)


def _service(when: datetime, name: str = "PSEXESVC") -> dict[str, Any]:
    return _flat(
        7045,
        when,
        "System",
        TARGET,
        ServiceName=name,
        ImagePath=f"%SystemRoot%\\{name}.exe",
        AccountName="LocalSystem",
    )


def _connection(when: datetime) -> dict[str, Any]:
    return _flat(
        3,
        when,
        SYSMON,
        SOURCE,
        Image="C:\\Windows\\System32\\mstsc.exe",
        User="CORP\\alee",
        SourceIp=SOURCE_IP,
        DestinationIp="192.0.2.20",
        DestinationPort=3389,
        Initiated="true",
    )


def _detect(tmp_path: Path, rows: list[dict[str, Any]]) -> list[StoredAlert]:
    logs = tmp_path / "logs" / "windows.json"
    logs.parent.mkdir(parents=True, exist_ok=True)
    logs.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    try:
        ingest_paths(store, [logs.parent], workers=0)
        _, alerts = run_detections(store, packaged_rules_dir())
    finally:
        store.close()
    return alerts


def _lateral(alerts: list[StoredAlert]) -> list[StoredAlert]:
    return [alert for alert in alerts if alert.analytic_id == "TW-LATERAL-002"]


def test_remote_desktop_from_an_alerted_workstation(tmp_path: Path) -> None:
    rows = [_suspect_start(), _logon(DAY + timedelta(minutes=20), 10, WorkstationName="WKS01")]
    hits = _lateral(_detect(tmp_path, rows))
    assert len(hits) == 1
    alert = hits[0]
    assert alert.title == "Remote desktop sign-in from a suspect source"
    assert alert.techniques == ["T1021.001"]
    values = {(entity.type, entity.value) for entity in alert.entities}
    assert {("host", TARGET), ("ip", SOURCE_IP), ("host", "WKS01"), ("user", "alee")} <= values
    assert "WKS01 has alerts" in alert.description


def test_remote_desktop_without_an_alert_is_quiet(tmp_path: Path) -> None:
    rows = [_logon(DAY + timedelta(minutes=20), 10, WorkstationName="WKS01")]
    assert not _lateral(_detect(tmp_path, rows))


def test_source_machine_found_from_its_own_connections(tmp_path: Path) -> None:
    # No workstation name on the sign-in; the source's Sysmon connection shows its address.
    rows = [_suspect_start(), _connection(DAY + timedelta(minutes=19)), _logon(DAY + timedelta(minutes=20), 10)]
    hits = _lateral(_detect(tmp_path, rows))
    assert len(hits) == 1
    assert ("host", SOURCE) in {(entity.type, entity.value) for entity in hits[0].entities}


def test_an_alert_long_before_does_not_count(tmp_path: Path) -> None:
    rows = [_suspect_start(), _logon(DAY + timedelta(hours=9), 10, WorkstationName="WKS01")]
    assert not _lateral(_detect(tmp_path, rows))


def test_network_sign_in_followed_by_a_new_service(tmp_path: Path) -> None:
    logon = DAY + timedelta(minutes=30)
    rows = [_suspect_start(), _logon(logon, 3, WorkstationName="WKS01"), _service(logon + timedelta(seconds=40))]
    hits = _lateral(_detect(tmp_path, rows))
    assert len(hits) == 1
    assert hits[0].title == "Remote service started from a suspect source"
    assert "PSEXESVC" in hits[0].description
    assert hits[0].evidence_count == 2


def test_network_sign_in_without_a_service_is_quiet(tmp_path: Path) -> None:
    logon = DAY + timedelta(minutes=30)
    # Opening a file share is a type 3 sign-in too, and a service created later is unrelated.
    rows = [_suspect_start(), _logon(logon, 3, WorkstationName="WKS01"), _service(logon + timedelta(minutes=10))]
    assert not _lateral(_detect(tmp_path, rows))


def test_accounts_that_say_nothing_are_quiet(tmp_path: Path) -> None:
    when = DAY + timedelta(minutes=20)
    rows = [
        _suspect_start(),
        _logon(when, 10, user="WKS01$", WorkstationName="WKS01"),
        _logon(when, 10, user="ANONYMOUS LOGON", WorkstationName="WKS01"),
        # A sign-in from the machine to itself is not movement.
        _logon(when, 10, IpAddress="127.0.0.1", WorkstationName="FS02"),
    ]
    assert not _lateral(_detect(tmp_path, rows))
