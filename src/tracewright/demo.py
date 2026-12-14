"""A small invented case to try Tracewright on without any logs of your own.

The demo writes four days of made-up logs, ingests them into a new case and runs the
packaged detections. The logs hold routine work (people signing in, a deploy pipeline, a
coding agent driven by its owner) and three intrusions:

- a password spray against Entra ID that ends in a sign-in and a Global Administrator grant,
- a Word document that starts encoded PowerShell, which then reads LSASS memory,
- a leaked cloud key driven in fast agent-like turns from a new network, ending in a login
  profile for another user.

Every name, address and key is invented. Addresses come from the documentation ranges
(RFC 5737) and domains from example.com, so nothing in the demo points at a real system.
The logs are generated, not shipped, so the package carries no data files for them.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from .detect.run import DetectReport, StoredAlert, packaged_rules_dir, run_detections
from .files import case_db_path, ensure_case_name
from .ingest.run import IngestReport, ingest_paths
from .store import CaseStore

START = datetime(2026, 11, 2, 0, 0, 0)
DAYS = 4
ATTACK = START + timedelta(days=3, hours=2)
SPRAY_IP = "203.0.113.50"
KEY_IP = "203.0.113.40"
OFFICE_IP = "192.0.2.30"
HOME_IP = "198.51.100.10"
RUNNER_NET = "192.0.2."
ACCOUNT = "111122223333"
PEOPLE = ["ada", "bo", "cy", "dee", "eli", "fay", "gus", "hal", "ivy", "jo"]
DOMAIN = "example.com"
HOST = "WKS01.corp.example.com"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
CLOUD_READS = [
    ("iam", "ListUsers"),
    ("iam", "ListRoles"),
    ("iam", "ListPolicies"),
    ("iam", "GetAccountSummary"),
    ("iam", "ListGroups"),
    ("iam", "ListAccessKeys"),
    ("iam", "GetUser"),
    ("s3", "ListBuckets"),
    ("s3", "GetBucketPolicy"),
    ("ec2", "DescribeInstances"),
    ("ec2", "DescribeSecurityGroups"),
    ("lambda", "ListFunctions"),
    ("rds", "DescribeDBInstances"),
    ("kms", "ListKeys"),
    ("secretsmanager", "ListSecrets"),
    ("organizations", "DescribeOrganization"),
]
# An invented, harmless script ("Write-Output 'demo'") in the UTF-16LE base64 form that
# PowerShell takes after -EncodedCommand.
ENCODED_SCRIPT = "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAnAGQAZQBtAG8AJwA="


@dataclass(frozen=True)
class DemoResult:
    case_path: Path
    logs_dir: Path
    ingest: IngestReport
    detect: DetectReport
    alerts: list[StoredAlert]


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def _write_jsonl(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _upn(name: str) -> str:
    return f"{name}@{DOMAIN}"


def _sign_in(when: datetime, user: str, ip: str, error: int, app: str = "Microsoft Teams") -> dict[str, Any]:
    return {
        "createdDateTime": _iso(when),
        "userPrincipalName": user,
        "ipAddress": ip,
        "status": {"errorCode": error},
        "appDisplayName": app,
    }


def _entra_sign_ins() -> list[dict[str, Any]]:
    rows = []
    for day in range(DAYS):
        for index, name in enumerate(PEOPLE):
            when = START + timedelta(days=day, hours=14, minutes=3 * index)
            rows.append(_sign_in(when, _upn(name), OFFICE_IP, 0))
        # One mistyped password a day from the office is routine.
        rows.append(_sign_in(START + timedelta(days=day, hours=15), _upn("bo"), OFFICE_IP, 50126))
    # The spray: one guess per account, a few seconds apart, then a guess that works.
    targets = [_upn(name) for name in PEOPLE] + [_upn(f"svc{number}") for number in range(12)]
    for index, user in enumerate(targets):
        rows.append(_sign_in(ATTACK + timedelta(seconds=8 * index), user, SPRAY_IP, 50126, "Azure Portal"))
    rows.append(_sign_in(ATTACK + timedelta(minutes=4), _upn("ada"), SPRAY_IP, 0, "Azure Portal"))
    rows.sort(key=lambda row: row["createdDateTime"])
    return rows


def _entra_audits() -> list[dict[str, Any]]:
    return [
        {
            "activityDateTime": _iso(ATTACK + timedelta(minutes=9)),
            "activityDisplayName": "Add member to role",
            "category": "RoleManagement",
            "result": "success",
            "initiatedBy": {"user": {"userPrincipalName": _upn("ada"), "ipAddress": SPRAY_IP}},
            "targetResources": [
                {"type": "User", "userPrincipalName": _upn("helpdesk")},
                {"type": "Role", "displayName": "Global Administrator"},
            ],
        }
    ]


def _windows_event(code: int, when: datetime, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "EventID": code,
        "Channel": SYSMON,
        "Hostname": HOST,
        "EventTime": when.strftime("%Y-%m-%d %H:%M:%S"),
        "UtcTime": when.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "AccountName": "SYSTEM",
    }
    record.update(fields)
    return record


def _process(when: datetime, parent: str, image: str, command: str, user: str = "CORP\\ada") -> dict[str, Any]:
    return _windows_event(
        1,
        when,
        Image=image,
        CommandLine=command,
        ParentImage=parent,
        User=user,
        Message=command,
    )


def _windows() -> list[dict[str, Any]]:
    explorer = "C:\\Windows\\explorer.exe"
    word = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"
    powershell = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    rows = []
    for day in range(DAYS):
        morning = START + timedelta(days=day, hours=14, minutes=10)
        rows.append(_process(morning, explorer, word, f'"{word}" /n "C:\\Users\\ada\\Documents\\plan.docx"'))
        rows.append(
            _process(
                morning + timedelta(minutes=30),
                explorer,
                powershell,
                f'"{powershell}" -NoProfile -File C:\\Scripts\\inventory.ps1',
            )
        )
    lure = ATTACK + timedelta(hours=1)
    rows.append(_process(lure, explorer, word, f'"{word}" /n "C:\\Users\\ada\\Downloads\\invoice.docm"'))
    rows.append(
        _process(
            lure + timedelta(seconds=20),
            word,
            powershell,
            f'"{powershell}" -NoP -W Hidden -EncodedCommand {ENCODED_SCRIPT}',
        )
    )
    rows.append(
        _windows_event(
            10,
            lure + timedelta(minutes=2),
            SourceImage=powershell,
            TargetImage="C:\\Windows\\system32\\lsass.exe",
            GrantedAccess="0x1FFFFF",
            User="CORP\\ada",
        )
    )
    rows.sort(key=lambda row: row["UtcTime"])
    return rows


def _identity(kind: str, name: str, key: str, role: str = "") -> dict[str, Any]:
    if kind == "user":
        return {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
            "accountId": ACCOUNT,
            "accessKeyId": key,
            "userName": name,
        }
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "sessionContext": {"attributes": {"mfaAuthenticated": "false"}},
    }


def _api_call(
    when: datetime, service: str, name: str, who: dict[str, Any], ip: str, request: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "userIdentity": who,
        "eventTime": _iso(when),
        "eventSource": f"{service}.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "Boto3/1.34",
        "requestParameters": request,
        "responseElements": None,
        "eventType": "AwsApiCall",
        "readOnly": name.startswith(("List", "Get", "Describe")),
        "recipientAccountId": ACCOUNT,
    }


def _turns(start: datetime, count: int, batch: int, gap_s: float, pause_s: float) -> list[datetime]:
    """Times of calls made the way a tool-using agent makes them: a few quick calls, then a
    pause while the model reads the results and picks the next step."""
    times = []
    when = start
    for index in range(count):
        if index and index % batch == 0:
            when += timedelta(seconds=pause_s)
        times.append(when)
        when += timedelta(seconds=gap_s)
    return times


def _cloudtrail() -> list[dict[str, Any]]:
    calls = CLOUD_READS * 3
    rows = []
    for day in range(DAYS):
        morning = START + timedelta(days=day, hours=15)
        # Ada drives a coding agent through her own SSO role from home.
        sso = _identity("role", _upn("ada"), "ASIA" + "ADASSOSESSION001", "AWSReservedSSO_Dev_1a2")
        for when, (service, name) in zip(_turns(morning, len(calls), 4, 0.4, 20), calls, strict=True):
            rows.append(_api_call(when, service, name, sso, HOME_IP))
        # A deploy pipeline on runners in one network: fast reads, then a scoped policy write.
        runner = f"{RUNNER_NET}{40 + day}"
        deploy = _identity("role", f"run-{day}", "ASIA" + f"DEPLOYRUNSESS{day:03d}", "deploy")
        later = morning + timedelta(hours=1)
        for index, (service, name) in enumerate(calls):
            rows.append(_api_call(later + timedelta(milliseconds=250 * index), service, name, deploy, runner))
        rows.append(_api_call(later + timedelta(seconds=10), "iam", "PutRolePolicy", deploy, runner))
    # The old CI key leaked: recon in agent turns from a new network, then a login profile.
    leaked = _identity("user", "ci-old", "AKIA" + "LEAKEDKEYEXAMPL1")
    key_start = ATTACK + timedelta(hours=3)
    for when, (service, name) in zip(_turns(key_start, len(calls), 4, 0.5, 15), calls, strict=True):
        rows.append(_api_call(when, service, name, leaked, KEY_IP))
    rows.append(
        _api_call(
            key_start + timedelta(minutes=5),
            "iam",
            "CreateLoginProfile",
            leaked,
            KEY_IP,
            request={"userName": "svc-report"},
        )
    )
    rows.sort(key=lambda row: row["eventTime"])
    return rows


def write_demo_logs(directory: Path) -> list[Path]:
    """Write the demo logs into a new, empty directory and return the files written."""
    directory.mkdir(parents=True, exist_ok=False)
    files = {
        directory / "entra" / "signIns-interactiveUser.jsonl": _entra_sign_ins(),
        directory / "entra" / "directoryAudits.jsonl": _entra_audits(),
        directory / "windows" / "sysmon.json": _windows(),
        directory / "aws" / "cloudtrail.json": _cloudtrail(),
    }
    for path, rows in files.items():
        _write_jsonl(path, rows)
    return list(files)


def run_demo(case_dir: Path, case: str = "demo") -> DemoResult:
    """Build the demo case. Refuse a case or log folder that already exists, so a second
    run never mixes into, or overwrites, earlier work."""
    ensure_case_name(case)
    if (case_dir / case / "case.duckdb").exists():
        raise ValueError(f"case {case} already exists in {case_dir}; pick another name with --case")
    logs = case_dir / case / "demo-logs"
    if logs.exists():
        raise ValueError(f"{logs} already exists; remove it or pick another name with --case")
    case_path = case_db_path(case, case_dir, create=True)
    write_demo_logs(logs)
    with CaseStore(case_path) as store:
        ingest = ingest_paths(store, [logs], workers=0)
        detect, alerts = run_detections(store, packaged_rules_dir())
    return DemoResult(case_path=case_path, logs_dir=logs, ingest=ingest, detect=detect, alerts=alerts)
