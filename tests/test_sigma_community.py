"""Rules written the way community Sigma rules are, against flat Windows and CloudTrail events.

Community rules name Sysmon and CloudTrail fields (Image, CommandLine, eventName), use
Sigma log source categories (process_creation, registry_set), wildcards, null values,
lists of selections and encoding modifiers. Each case checks a match and a near miss.
Every rule and value here is invented for the test.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tracewright.detect.run import load_rule_dirs, packaged_rules_dir
from tracewright.detect.sigma import MAX_RULE_FILE_BYTES, RuleError, compile_rule, load_rules
from tracewright.ingest.run import ingest_paths
from tracewright.models import EXTRA_LIMIT, EXTRA_VALUE_LIMIT, Event
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 9, 0, 0)
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SECURITY = "Security"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"


def _flat(code: int, minute: int, channel: str = SYSMON, **fields: Any) -> dict[str, Any]:
    when = DAY + timedelta(minutes=minute)
    record: dict[str, Any] = {
        "EventID": code,
        "Channel": channel,
        "Hostname": "WKS07.corp.example",
        "EventTime": when.strftime("%Y-%m-%d %H:%M:%S"),
    }
    record.update(fields)
    return record


EVENTS = [
    _flat(
        1,
        1,
        Image="C:\\Windows\\System32\\certutil.exe",
        CommandLine="certutil.exe -urlcache -f http://files.example/a.txt a.txt",
        ParentImage="C:\\Windows\\System32\\cmd.exe",
        OriginalFileName="CertUtil.exe",
        User="CORP\\dkim",
    ),
    _flat(
        1,
        2,
        Image="C:\\Windows\\System32\\certutil.exe",
        CommandLine="certutil.exe /urlcache /f http://files.example/b.txt b.txt",
        ParentImage="C:\\Windows\\System32\\cmd.exe",
        OriginalFileName="CertUtil.exe",
        User="CORP\\dkim",
    ),
    _flat(
        1,
        3,
        Image="C:\\Users\\dkim\\AppData\\Local\\Temp\\renamed.exe",
        CommandLine="renamed.exe -urlcache -f http://files.example/c.txt c.txt",
        ParentImage="C:\\Windows\\System32\\cmd.exe",
        OriginalFileName="CertUtil.exe",
        User="CORP\\dkim",
    ),
    _flat(
        1,
        4,
        Image="C:\\Windows\\System32\\certutil.exe",
        CommandLine="certutil.exe -hashfile report.pdf SHA256",
        ParentImage="C:\\Windows\\explorer.exe",
        OriginalFileName="CertUtil.exe",
        User="CORP\\dkim",
    ),
    _flat(
        4688,
        5,
        channel=SECURITY,
        NewProcessName="C:\\Windows\\System32\\whoami.exe",
        CommandLine="whoami /all",
        ParentProcessName="C:\\Windows\\System32\\cmd.exe",
        SubjectUserName="dkim",
    ),
    _flat(
        13,
        6,
        Image="C:\\Windows\\System32\\reg.exe",
        TargetObject="HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater",
        Details="C:\\Users\\Public\\upd.exe",
        EventType="SetValue",
    ),
    _flat(
        13,
        7,
        Image="C:\\Program Files\\Vendor\\agent.exe",
        TargetObject="HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VendorAgent",
        Details="C:\\Program Files\\Vendor\\agent.exe",
        EventType="SetValue",
    ),
    _flat(
        12,
        8,
        Image="C:\\Windows\\System32\\reg.exe",
        TargetObject="HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
        EventType="DeleteKey",
    ),
    _flat(
        12,
        9,
        Image="C:\\Windows\\System32\\reg.exe",
        TargetObject="HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
        EventType="CreateKey",
    ),
    _flat(
        4104,
        10,
        channel=POWERSHELL,
        # "Invoke-Mimikatz" written as UTF-16LE base64 inside a longer encoded string.
        ScriptBlockText="$p = 'QQBBAEkAbgB2AG8AawBlAC0ATQBpAG0AaQBrAGEAdAB6AA=='",
    ),
    _flat(
        4104,
        11,
        channel=POWERSHELL,
        ScriptBlockText="Get-ChildItem C:\\Reports | Sort-Object Length",
    ),
    _flat(
        7,
        12,
        Image="C:\\Users\\dkim\\Downloads\\viewer.exe",
        ImageLoaded="C:\\Users\\dkim\\Downloads\\version.dll",
        Signed="false",
    ),
    _flat(
        7,
        13,
        Image="C:\\Program Files\\Viewer\\viewer.exe",
        ImageLoaded="C:\\Windows\\System32\\version.dll",
        Signed="true",
    ),
    _flat(
        22,
        14,
        Image="C:\\Users\\dkim\\AppData\\Local\\Temp\\renamed.exe",
        QueryName="paste.example",
    ),
]

CLOUDTRAIL = [
    {
        "eventVersion": "1.08",
        "eventTime": "2026-12-07T10:00:00Z",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.40",
        "userAgent": "aws-cli/2.15",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ops-bot", "userName": "ops-bot"},
        "requestParameters": {"name": "main-trail"},
        "recipientAccountId": "111122223333",
    },
    {
        "eventVersion": "1.08",
        "eventTime": "2026-12-07T10:01:00Z",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.40",
        "userAgent": "aws-cli/2.15",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/ops-bot", "userName": "ops-bot"},
        "requestParameters": {"name": "main-trail"},
        "recipientAccountId": "111122223333",
        "errorCode": "AccessDenied",
    },
]


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("community")
    logs = root / "logs"
    logs.mkdir()
    (logs / "windows.json").write_text("".join(json.dumps(row) + "\n" for row in EVENTS), encoding="utf-8")
    (logs / "cloudtrail.json").write_text(json.dumps({"Records": CLOUDTRAIL}), encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


def _matches(store: CaseStore, rule: dict[str, Any], column: str = "process_command_line") -> list[str]:
    compiled = compile_rule(rule)
    rows = store.execute(
        f"SELECT coalesce(CAST({column} AS VARCHAR), '') FROM events_deduped WHERE {compiled.where_sql}",
        compiled.params,
    ).fetchall()
    return sorted(str(row[0]) for row in rows)


def _rule(detection: dict[str, Any], logsource: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "title": "community style",
        "logsource": logsource or {"product": "windows", "category": "process_creation"},
        "detection": detection,
    }


def test_process_creation_reads_sysmon_and_security_with_their_own_field_names(case: CaseStore) -> None:
    found = _matches(
        case,
        _rule(
            {
                "selection": {
                    "Image|endswith": ["\\certutil.exe", "\\whoami.exe"],
                    "ParentImage|endswith": "\\cmd.exe",
                },
                "condition": "selection",
            }
        ),
    )
    assert found == [
        "certutil.exe -urlcache -f http://files.example/a.txt a.txt",
        "certutil.exe /urlcache /f http://files.example/b.txt b.txt",
        "whoami /all",
    ]


def test_windash_matches_dash_and_slash_switches(case: CaseStore) -> None:
    detection = {"selection": {"CommandLine|windash|contains": " -urlcache "}, "condition": "selection"}
    assert len(_matches(case, _rule(detection))) == 3
    plain = {"selection": {"CommandLine|contains": " -urlcache "}, "condition": "selection"}
    assert len(_matches(case, _rule(plain))) == 2


def test_list_of_maps_matches_any_and_kept_windows_fields_are_read(case: CaseStore) -> None:
    # A renamed copy is caught by its original file name, which lives in the extra fields.
    detection = {
        "selection_img": [{"Image|endswith": "\\certutil.exe"}, {"OriginalFileName": "CertUtil.exe"}],
        "selection_cli": {"CommandLine|contains": "urlcache"},
        "condition": "all of selection_*",
    }
    found = _matches(case, _rule(detection))
    assert len(found) == 3
    assert any(item.startswith("renamed.exe") for item in found)


def test_wildcards_escapes_and_null(case: CaseStore) -> None:
    star = {"selection": {"CommandLine": "certutil.exe -* SHA256"}, "condition": "selection"}
    assert _matches(case, _rule(star)) == ["certutil.exe -hashfile report.pdf SHA256"]
    one = {"selection": {"CommandLine": "whoami /al?"}, "condition": "selection"}
    assert _matches(case, _rule(one)) == ["whoami /all"]
    escaped = {"selection": {"CommandLine": "whoami /al\\?"}, "condition": "selection"}
    assert _matches(case, _rule(escaped)) == []
    # Security process starts carry no original file name; null matches a missing field.
    missing = {
        "selection": {"Image|endswith": "\\whoami.exe", "OriginalFileName": None},
        "condition": "selection",
    }
    assert _matches(case, _rule(missing)) == ["whoami /all"]


def test_cased_and_exists(case: CaseStore) -> None:
    cased = {"selection": {"CommandLine|cased|contains": "SHA256"}, "condition": "selection"}
    assert len(_matches(case, _rule(cased))) == 1
    lower = {"selection": {"CommandLine|cased|contains": "sha256"}, "condition": "selection"}
    assert _matches(case, _rule(lower)) == []
    exists = {"selection": {"OriginalFileName|exists": False}, "condition": "selection"}
    assert _matches(case, _rule(exists)) == ["whoami /all"]


def test_registry_categories_and_details(case: CaseStore) -> None:
    run_key = {
        "selection": {"TargetObject|contains": "\\CurrentVersion\\Run\\"},
        "filter_vendor": {"Details|startswith": "C:\\Program Files\\"},
        "condition": "selection and not filter_vendor",
    }
    assert _matches(case, _rule(run_key, {"product": "windows", "category": "registry_set"}), "target_resource") == [
        "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater"
    ]
    deleted = {"selection": {"TargetObject|endswith": "\\Windows Defender"}, "condition": "selection"}
    removed = _matches(case, _rule(deleted, {"product": "windows", "category": "registry_delete"}), "event_id")
    added = _matches(case, _rule(deleted, {"product": "windows", "category": "registry_add"}), "event_id")
    assert len(removed) == 1
    assert len(added) == 1
    assert removed != added


def test_base64offset_finds_utf16_text_inside_an_encoded_string(case: CaseStore) -> None:
    detection = {
        "selection": {"ScriptBlockText|utf16le|base64offset|contains": "Invoke-Mimikatz"},
        "condition": "selection",
    }
    found = _matches(case, _rule(detection, {"product": "windows", "category": "ps_script"}))
    assert len(found) == 1
    assert "QQBBAE" in found[0]


def test_image_load_and_dns_query(case: CaseStore) -> None:
    unsigned = {
        "selection": {"ImageLoaded|endswith": "\\version.dll"},
        "filter_system": {"ImageLoaded|startswith": "C:\\Windows\\System32\\"},
        "condition": "selection and not filter_system",
    }
    assert _matches(case, _rule(unsigned, {"product": "windows", "category": "image_load"}), "file_path") == [
        "C:\\Users\\dkim\\Downloads\\version.dll"
    ]
    dns = {"selection": {"QueryName|endswith": ".example", "Image|contains": "\\Temp\\"}, "condition": "selection"}
    assert _matches(case, _rule(dns, {"product": "windows", "category": "dns_query"}), "dns_question") == [
        "paste.example"
    ]


def test_cloudtrail_field_names(case: CaseStore) -> None:
    detection = {
        "selection": {"eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging"},
        "filter_failed": {"errorCode": "AccessDenied"},
        "condition": "selection and not filter_failed",
    }
    found = _matches(case, _rule(detection, {"product": "aws", "service": "cloudtrail"}), "user_id")
    assert found == ["arn:aws:iam::111122223333:user/ops-bot"]


def test_a_field_tracewright_does_not_keep_never_decides_a_match(case: CaseStore) -> None:
    # The field name is made up, so it stays unknown as the kept fields grow.
    # In a filter it can only suppress: rows where it would decide the outcome are dropped,
    # and rows the known part of the filter already rules out still match.
    filtered = _rule(
        {
            "selection": {"CommandLine|contains": "urlcache"},
            "filter": {"Image|endswith": "\\certutil.exe", "ExampleUnkeptField|contains": "10.0"},
            "condition": "selection and not filter",
        }
    )
    assert compile_rule(filtered).unknown_fields == ["ExampleUnkeptField"]
    assert _matches(case, filtered) == ["renamed.exe -urlcache -f http://files.example/c.txt c.txt"]
    # A filter that rests on it alone would drop every row, so such a rule is refused.
    filter_only = _rule(
        {
            "selection": {"CommandLine|contains": "urlcache"},
            "filter": {"ExampleUnkeptField|contains": "10.0"},
            "condition": "selection and not filter",
        }
    )
    with pytest.raises(RuleError, match="ExampleUnkeptField"):
        compile_rule(filter_only)
    # Beside a field it does keep, the known half still matches.
    either = _rule(
        {
            "selection_known": {"CommandLine|contains": "whoami"},
            "selection_unknown": {"ExampleUnkeptField|contains": "10.0"},
            "condition": "1 of selection_*",
        }
    )
    assert _matches(case, either) == ["whoami /all"]
    # A rule that could only match on such fields is refused.
    only = _rule({"selection": {"ExampleUnkeptField|contains": "10.0"}, "condition": "selection"})
    with pytest.raises(RuleError, match="ExampleUnkeptField"):
        compile_rule(only)


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        (
            _rule({"s": {"CommandLine": "x"}, "condition": "s"}, {"product": "windows", "service": "example"}),
            "log source",
        ),
        # A Windows category on a product with no source for it. Linux process_creation
        # now runs on Sysmon for Linux, so macOS stands in for the unsupported case.
        (
            _rule({"s": {"CommandLine": "x"}, "condition": "s"}, {"product": "macos", "category": "process_creation"}),
            "log source",
        ),
        (_rule({"s": {"CommandLine": "x"}, "condition": "s"}, {"category": "proxy"}), "log source"),
        (_rule({"s": {"CommandLine|fieldref|re": "Image"}, "condition": "s"}), "fieldref cannot be combined"),
        (_rule({"s": {"CommandLine|example_modifier": "x"}, "condition": "s"}), "unsupported modifier"),
        # expand is supported now, but a placeholder the tuning file does not list still
        # refuses the rule, with the placeholder named.
        (_rule({"s": {"CommandLine|expand": "%x%"}, "condition": "s"}), "placeholder %x% has no values"),
        (_rule({"s": {"CommandLine|re": "(?<=a)b"}, "condition": "s"}), "lookaround"),
        (_rule({"s": {"CommandLine|contains|i": "x"}, "condition": "s"}), "only to re"),
        (_rule({"s": {"CommandLine|contains": None}, "condition": "s"}), "null"),
    ],
)
def test_unsupported_rules_are_refused_with_a_reason(rule: dict[str, Any], message: str) -> None:
    with pytest.raises(RuleError, match=message):
        compile_rule(rule)


def _write(directory: Path, name: str, rule_id: str, action: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(
        f"title: {rule_id}\nid: {rule_id}\n"
        f"detection:\n  selection:\n    event.action: {action}\n  condition: selection\n",
        encoding="utf-8",
    )


def test_rule_directories_are_read_recursively_and_duplicate_ids_are_reported(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    _write(first / "nested" / "deeper", "a.yml", "rule-a", "x")
    _write(second, "a-copy.yaml", "rule-a", "y")
    _write(second, "b.yml", "rule-b", "z")
    rules, failures = load_rule_dirs([first, second])
    assert [rule.rule_id for rule in rules] == ["rule-a", "rule-b"]
    assert len(failures) == 1
    assert "duplicate rule id" in failures[0].error
    assert failures[0].path.endswith("a-copy.yaml")


def test_oversized_rule_file_is_reported_not_read(tmp_path: Path) -> None:
    # Sized from the limit, so the test still writes a file past it if the limit changes.
    (tmp_path / "big.yml").write_text("title: big\n" + "#" * MAX_RULE_FILE_BYTES, encoding="utf-8")
    rules, failures = load_rules(tmp_path)
    assert rules == []
    assert "too large" in failures[0].error


def test_packaged_rules_use_only_fields_tracewright_keeps() -> None:
    rules, failures = load_rules(packaged_rules_dir())
    assert failures == []
    assert [rule.path for rule in rules if rule.unknown_fields] == []


def test_extra_fields_stay_valid_json_when_they_are_long() -> None:
    value = "v" * (EXTRA_VALUE_LIMIT - 10)
    event = Event(event_time=DAY, extra=json.dumps({f"Field{index}": value for index in range(30)}))
    event.seal("x.json", 1)
    kept = json.loads(event.extra)
    assert 0 < len(kept) < 30
    assert all(item == value for item in kept.values())
    assert len(event.extra) <= EXTRA_LIMIT


def _cli(*args: str) -> dict[str, Any]:
    done = subprocess.run(
        [sys.executable, "-m", "tracewright", *args], capture_output=True, text=True, check=False, timeout=300
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def test_cli_rules_run_beside_the_packaged_rules(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "windows.json").write_text("".join(json.dumps(row) + "\n" for row in EVENTS), encoding="utf-8")
    cases = tmp_path / "cases"
    _cli("ingest", "--case", "c", "--case-dir", str(cases), "--input", str(logs), "--workers", "0")
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "whoami.yml").write_text(
        "title: whoami all\nid: local-whoami\nlogsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n  selection:\n    CommandLine: whoami /all\n  condition: selection\nlevel: low\n",
        encoding="utf-8",
    )
    builtin = len(load_rules(packaged_rules_dir())[0])
    both = _cli("detect", "--case", "c", "--case-dir", str(cases), "--rules", str(mine))
    assert both["rules_loaded"] == builtin + 1
    only = _cli("detect", "--case", "c", "--case-dir", str(cases), "--rules", str(mine), "--no-default-rules")
    assert only["rules_loaded"] == 1
    assert only["sigma_alerts"] == 1


def test_detect_on_a_missing_case_fails(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "tracewright", "--case-dir", str(tmp_path), "detect", "--case", "nosuch"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 1
    assert "no case named nosuch" in result.stderr
    assert not (tmp_path / "nosuch").exists()
