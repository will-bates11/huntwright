"""Password sprays counted once when the same sign-ins are loaded from two logs.

Every value in this module is invented.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.run import ingest_paths
from tracewright.models import Entity
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 0, 0, tzinfo=UTC)
BOTH = "203.0.113.77"
UAL_ONLY = "198.51.100.77"
EXPORTED_TWICE = "192.0.2.77"


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _signin(when: datetime, upn: str, ip: str, correlation: str) -> dict:
    # SigninLogs keeps when each record was logged, a little after the sign-in.
    return {
        "TimeGenerated": _iso(when + timedelta(seconds=70)),
        "CreatedDateTime": _iso(when),
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "Type": "SigninLogs",
        "ResultType": "50126",
        "UserPrincipalName": upn,
        "IPAddress": ip,
        "AppDisplayName": "Office 365",
        "CorrelationId": correlation,
    }


def _ual(when: datetime, upn: str, ip: str, serial: int) -> dict:
    # The Unified Audit Log keeps the sign-in's own time and writes the name as typed.
    return {
        "CreationTime": when.strftime("%Y-%m-%dT%H:%M:%S"),
        "Id": f"aaaaaaaa-0000-4000-8000-{serial:012d}",
        "Operation": "UserLoginFailed",
        "OrganizationId": "11111111-2222-4333-8444-555555555555",
        "RecordType": 15,
        "ResultStatus": "Success",
        "UserType": 0,
        "Version": 1,
        "Workload": "AzureActiveDirectory",
        "ClientIP": ip,
        "UserId": upn.capitalize(),
        "AzureActiveDirectoryEventType": 1,
        "ErrorNumber": "50126",
        "LogonError": "InvalidUserNameOrPassword",
    }


def _lines(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    root = tmp_path_factory.mktemp("spray-copies")
    logs = root / "logs"
    signins: list[dict] = []
    ual: list[dict] = []
    exported: list[dict] = []
    for index in range(25):
        when = T0 + timedelta(seconds=20 * index)
        upn = f"user{index:02d}@corp.example"
        signins.append(_signin(when, upn, BOTH, f"bbbbbbbb-0000-4000-8000-{index:012d}"))
        ual.append(_ual(when, upn, BOTH, index))
    for index in range(22):
        when = T0 + timedelta(hours=3, seconds=20 * index)
        ual.append(_ual(when, f"staff{index:02d}@corp.example", UAL_ONLY, 100 + index))
    for index in range(21):
        when = T0 + timedelta(hours=6, seconds=20 * index)
        exported.append(_signin(when, f"temp{index:02d}@corp.example", EXPORTED_TWICE, f"dddd-{index}"))
    _lines(logs / "sentinel" / "SigninLogs.jsonl", signins + exported)
    _lines(logs / "m365-ual" / "ual.jsonl", ual)
    # A second export of part of the same table, as when two collectors kept it.
    _lines(logs / "second-export" / "SigninLogs.jsonl", exported)

    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    _report, alerts = run_detections(store, packaged_rules_dir())
    store.close()
    return alerts


def _spray(alerts: list[StoredAlert], ip: str) -> list[StoredAlert]:
    return [
        alert
        for alert in alerts
        if alert.analytic_id == "TW-SPRAY-002" and Entity(type="ip", value=ip) in alert.entities
    ]


def test_audit_log_copy_of_signinlogs_counts_once(detected: list[StoredAlert]) -> None:
    [alert] = _spray(detected, BOTH)
    assert alert.evidence_count == 25
    assert alert.description == "25 failed sign-ins for 25 accounts from one address."


def test_audit_log_alone_still_counts(detected: list[StoredAlert]) -> None:
    [alert] = _spray(detected, UAL_ONLY)
    assert alert.evidence_count == 22
    assert alert.description == "22 failed sign-ins for 22 accounts from one address."


def test_two_exports_of_one_table_count_once(detected: list[StoredAlert]) -> None:
    [alert] = _spray(detected, EXPORTED_TWICE)
    assert alert.evidence_count == 21
