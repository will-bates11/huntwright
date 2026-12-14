"""Rules that compare one field with another field of the same event (Sigma's fieldref).

Every event and rule here is invented: hosts, users and paths are made up, addresses are
documentation ranges and the AWS account is the documentation example.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tracewright.detect.sigma import RuleError, compile_rule, load_rules
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 9, 0, 0)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
NOTEPAD = "C:\\Windows\\System32\\notepad.exe"
ACCOUNT = "111122223333"


def _flat(code: int, minute: int, channel: str = SYSMON, **fields: Any) -> dict[str, Any]:
    when = DAY + timedelta(minutes=minute)
    record: dict[str, Any] = {
        "EventID": code,
        "Channel": channel,
        "Hostname": "WKS09.corp.example",
        "EventTime": when.strftime("%Y-%m-%d %H:%M:%S"),
    }
    record.update(fields)
    return record


EVENTS = [
    # A program that starts another copy of itself.
    _flat(
        1,
        1,
        Image="C:\\Users\\pat\\AppData\\Local\\Temp\\loader.exe",
        ParentImage="C:\\Users\\pat\\AppData\\Local\\Temp\\LOADER.EXE",
        CommandLine="C:\\Users\\pat\\AppData\\Local\\Temp\\loader.exe --stage 2",
        User="CORP\\pat",
        ParentUser="CORP\\pat",
    ),
    # A normal parent and child, with the child started as another user.
    _flat(
        1,
        2,
        Image=NOTEPAD,
        ParentImage="C:\\Windows\\explorer.exe",
        CommandLine="notepad.exe report.txt",
        User="CORP\\svc-backup",
        ParentUser="CORP\\pat",
    ),
    # The same pair, started as the same user in another case.
    _flat(
        1,
        3,
        Image=NOTEPAD,
        ParentImage="C:\\Windows\\explorer.exe",
        CommandLine="notepad.exe notes.txt",
        User="corp\\PAT",
        ParentUser="CORP\\pat",
    ),
    # Neither side of the comparison is present.
    _flat(1, 4, CommandLine="tool.exe --noimage"),
    # A program that deletes its own file.
    _flat(
        23,
        5,
        Image="C:\\ProgramData\\cleanup\\wipe.exe",
        TargetFilename="C:\\ProgramData\\cleanup\\wipe.exe",
    ),
    # An ordinary delete.
    _flat(
        23,
        6,
        Image="C:\\Windows\\System32\\cleanmgr.exe",
        TargetFilename="C:\\Windows\\Temp\\old.log",
    ),
    # Explicit credentials for another account and for the same account.
    _flat(
        4648, 7, channel="Security", SubjectUserName="pat", TargetUserName="admin-jo", ProcessName="C:\\Tools\\a.exe"
    ),
    _flat(4648, 8, channel="Security", SubjectUserName="pat", TargetUserName="Pat", ProcessName="C:\\Tools\\b.exe"),
]


def _key_event(minute: int, caller: str, request: dict[str, Any], key_user: str) -> dict[str, Any]:
    return {
        "eventVersion": "1.08",
        "eventTime": (DAY + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.25",
        "userAgent": "aws-cli/2.15",
        "userIdentity": {"type": "IAMUser", "arn": f"arn:aws:iam::{ACCOUNT}:user/{caller}", "userName": caller},
        "requestParameters": request,
        "responseElements": {"accessKey": {"userName": key_user, "status": "Active"}},
        "recipientAccountId": ACCOUNT,
    }


CLOUDTRAIL = [
    # A key made for another user.
    _key_event(20, "ops-lee", {"userName": "build-bot"}, "build-bot"),
    # A key a user makes for themselves names no user in the request.
    _key_event(21, "ops-kim", {}, "ops-kim"),
]


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("fieldref")
    logs = root / "logs"
    logs.mkdir()
    (logs / "windows.json").write_text("".join(json.dumps(row) + "\n" for row in EVENTS), encoding="utf-8")
    (logs / "cloudtrail.json").write_text(json.dumps({"Records": CLOUDTRAIL}), encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


def _matches(store: CaseStore, rule: dict[str, Any], column: str) -> list[str]:
    compiled = compile_rule(rule)
    rows = store.execute(
        f"SELECT coalesce(CAST({column} AS VARCHAR), '') FROM events_deduped WHERE {compiled.where_sql}",
        compiled.params,
    ).fetchall()
    return sorted(str(row[0]) for row in rows)


def _rule(detection: dict[str, Any], logsource: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "title": "field reference",
        "logsource": logsource or {"product": "windows", "category": "process_creation"},
        "detection": detection,
    }


def test_equal_fields_match_ignoring_case_unless_cased(case: CaseStore) -> None:
    same = _rule({"selection": {"Image|fieldref": "ParentImage"}, "condition": "selection"})
    assert _matches(case, same, "process_command_line") == [
        "C:\\Users\\pat\\AppData\\Local\\Temp\\loader.exe --stage 2"
    ]
    cased = _rule({"selection": {"Image|fieldref|cased": "ParentImage"}, "condition": "selection"})
    assert _matches(case, cased, "process_command_line") == []


def test_missing_fields_on_both_sides_are_not_equal(case: CaseStore) -> None:
    rule = _rule({"selection": {"Image|fieldref": "ParentImage"}, "condition": "selection"})
    assert "tool.exe --noimage" not in _matches(case, rule, "process_command_line")


def test_filter_on_a_field_reference_drops_same_user_children(case: CaseStore) -> None:
    rule = _rule(
        {
            "selection": {"Image|endswith": "\\notepad.exe"},
            "filter_main_same_user": {"User|fieldref": "ParentUser"},
            "condition": "selection and not 1 of filter_main_*",
        }
    )
    assert _matches(case, rule, "process_command_line") == ["notepad.exe report.txt"]


def test_contains_startswith_and_endswith(case: CaseStore) -> None:
    contains = _rule({"selection": {"CommandLine|fieldref|contains": "Image"}, "condition": "selection"})
    starts = _rule({"selection": {"CommandLine|fieldref|startswith": "Image"}, "condition": "selection"})
    ends = _rule({"selection": {"ParentImage|fieldref|endswith": "Image"}, "condition": "selection"})
    expected = ["C:\\Users\\pat\\AppData\\Local\\Temp\\loader.exe --stage 2"]
    assert _matches(case, contains, "process_command_line") == expected
    assert _matches(case, starts, "process_command_line") == expected
    assert _matches(case, ends, "process_command_line") == expected


def test_a_list_of_references_matches_any_and_all_needs_every_one(case: CaseStore) -> None:
    either = _rule({"selection": {"Image|fieldref": ["ParentImage", "CommandLine"]}, "condition": "selection"})
    both = _rule({"selection": {"Image|fieldref|all": ["ParentImage", "CommandLine"]}, "condition": "selection"})
    assert _matches(case, either, "process_command_line") == [
        "C:\\Users\\pat\\AppData\\Local\\Temp\\loader.exe --stage 2"
    ]
    assert _matches(case, both, "process_command_line") == []


def test_file_deleted_by_its_own_program(case: CaseStore) -> None:
    rule = _rule(
        {"selection": {"TargetFilename|fieldref": "Image"}, "condition": "selection"},
        {"product": "windows", "category": "file_delete"},
    )
    assert _matches(case, rule, "file_path") == ["C:\\ProgramData\\cleanup\\wipe.exe"]


def test_security_log_names_compared(case: CaseStore) -> None:
    rule = _rule(
        {
            "selection": {"EventID": 4648},
            "filter_main_same_user": {"SubjectUserName|fieldref": "TargetUserName"},
            "condition": "selection and not 1 of filter_main_*",
        },
        {"product": "windows", "service": "security"},
    )
    assert _matches(case, rule, "process_name") == ["C:\\Tools\\a.exe"]


def test_cloudtrail_key_made_for_someone_else(case: CaseStore) -> None:
    rule = _rule(
        {
            "selection": {"eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey"},
            "filter_main_same_user": {"userIdentity.arn|fieldref|contains": "responseElements.accessKey.userName"},
            "condition": "selection and not 1 of filter_main_*",
        },
        {"product": "aws", "service": "cloudtrail"},
    )
    assert _matches(case, rule, "user_id") == [f"arn:aws:iam::{ACCOUNT}:user/ops-lee"]


def test_cloudtrail_key_for_the_caller_names_the_caller_as_target(case: CaseStore) -> None:
    rows = case.execute(
        "SELECT user_name, target_user_name FROM events_deduped WHERE event_action = 'CreateAccessKey' ORDER BY 1"
    ).fetchall()
    assert rows == [("ops-kim", "ops-kim"), ("ops-lee", "build-bot")]


def test_a_reference_to_a_field_tracewright_does_not_keep_is_unknown() -> None:
    only = _rule({"selection": {"Image|fieldref": "ExampleUnkeptField"}, "condition": "selection"})
    with pytest.raises(RuleError, match="ExampleUnkeptField"):
        compile_rule(only)
    beside = _rule(
        {
            "selection": {"Image|endswith": "\\notepad.exe"},
            "filter": {"Image|fieldref": "ExampleUnkeptField"},
            "condition": "selection and not filter",
        }
    )
    with pytest.raises(RuleError, match="ExampleUnkeptField"):
        compile_rule(beside)


@pytest.mark.parametrize(
    ("selection", "message"),
    [
        ({"Image|fieldref|re": "ParentImage"}, "cannot be combined with re"),
        ({"Image|fieldref|base64": "ParentImage"}, "cannot be combined with base64"),
        ({"Image|fieldref|windash": "ParentImage"}, "cannot be combined with windash"),
        ({"Image|fieldref|gt": "ParentImage"}, "cannot be combined with gt"),
        ({"Image|fieldref": None}, "field names"),
        ({"Image|fieldref": 5}, "field names"),
        ({"Image|fieldref": ""}, "field names"),
        ({"Image|fieldref": "ParentImage') OR 1=1 --"}, "unknown field"),
        ({"Image|fieldref": ["ParentImage"] * 513}, "more than 512"),
    ],
)
def test_bad_field_references_are_refused(selection: dict[str, Any], message: str) -> None:
    with pytest.raises(RuleError, match=message):
        compile_rule(_rule({"selection": selection, "condition": "selection"}))


def test_rule_files_with_field_references_load(tmp_path: Path) -> None:
    rule = _rule({"selection": {"Image|fieldref": "ParentImage"}, "condition": "selection"})
    rule["id"] = "8d7f1c2e-0000-4000-8000-00000000f1e1"
    (tmp_path / "self.yml").write_text(json.dumps(rule), encoding="utf-8")
    rules, failures = load_rules(tmp_path)
    assert failures == []
    assert [loaded.title for loaded in rules] == ["field reference"]
