"""Smaller Windows logs, more Sysmon event types and large rule files.

Every event here is invented: hosts, users, paths, certificates and hashes are made up,
and addresses are documentation ranges.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from tracewright.detect import sigma
from tracewright.detect.sigma import RuleError, compile_rule, compile_rule_file, load_rules
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

_NS = 'xmlns="http://schemas.microsoft.com/win/2004/08/events/event"'


def _event(host: str, provider: str, channel: str, code: int, data: dict[str, str] | list[str]) -> str:
    if isinstance(data, dict):
        body = "".join(f"<Data Name='{name}'>{value}</Data>" for name, value in data.items())
    else:
        body = "".join(f"<Data>{value}</Data>" for value in data)
    return (
        f"<Event {_NS}><System><Provider Name='{provider}'/><EventID>{code}</EventID>"
        f"<TimeCreated SystemTime='2026-12-07T19:00:00.000Z'/><Channel>{channel}</Channel>"
        f"<Computer>{host}.corp.example.com</Computer></System><EventData>{body}</EventData></Event>"
    )


_SYSMON = "Microsoft-Windows-Sysmon/Operational"


def _sysmon(host: str, code: int, data: dict[str, str]) -> str:
    return _event(host, "Microsoft-Windows-Sysmon", _SYSMON, code, data)


XML = (
    "<Events>"
    + _event(
        "ws01",
        "Microsoft-Windows-AppModel-Runtime",
        "Microsoft-Windows-AppModel-Runtime/Admin",
        201,
        {"ImageName": "psexec.exe"},
    )
    + _event(
        "ws02",
        "Microsoft-Windows-AppxPackaging",
        "Microsoft-Windows-AppxPackaging/Operational",
        157,
        {"subjectName": "CN=Example Signer Ltd, O=Example Signer Ltd, C=US"},
    )
    + _event("ws03", "Microsoft-Windows-CAPI2", "Microsoft-Windows-CAPI2/Operational", 70, {"Result": "0"})
    + _event(
        "ws04",
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System",
        "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational",
        1007,
        {"Thumbprint": "00aa"},
    )
    + _event(
        "ws05",
        "Microsoft-Windows-LDAP-Client",
        "Microsoft-Windows-LDAP-Client/Debug",
        30,
        {"SearchFilter": "(sAMAccountType=805306368)", "DistinguishedName": "DC=corp,DC=example,DC=com"},
    )
    + _event(
        "ws06",
        "Microsoft-Windows-SMBServer",
        "Microsoft-Windows-SMBServer/Connectivity",
        4000,
        {
            "ShareName": "\\\\*\\ADMIN$",
            "SigningUsed": "false",
            "EncyptionUsed": "false",
            "ClientAddress": "203.0.113.9",
        },
    )
    + _event(
        "ws07",
        "Microsoft-ServiceBus-Client",
        "Microsoft-ServiceBus-Client/Operational",
        40300,
        ["Listener connected to sb://relay-01.servicebus.example.com"],
    )
    # Sysmon: a file time changed, an executable written, the service stopped, a
    # configuration change and an error.
    + _sysmon(
        "ws08",
        2,
        {
            "Image": "C:\\Windows\\System32\\dns.exe",
            "TargetFilename": "C:\\Windows\\System32\\x.dll",
            "CreationUtcTime": "2019-01-01 00:00:00.000",
            "PreviousCreationUtcTime": "2026-12-07 18:59:00.000",
        },
    )
    + _sysmon("ws09", 29, {"Image": "C:\\Tools\\iexpress.exe", "TargetFilename": "C:\\Users\\pat\\a.sed"})
    + _sysmon("ws10", 4, {"State": "Stopped"})
    + _sysmon("ws11", 4, {"State": "Started"})
    + _sysmon("ws12", 16, {"Configuration": "C:\\Tools\\sysmon.xml"})
    + _sysmon("ws13", 255, {"Description": "Failed to connect to the driver to update configuration"})
    # Classic PowerShell provider start, with its unnamed values.
    + _event(
        "ws14",
        "PowerShell",
        "Windows PowerShell",
        600,
        ["Registry", "Started", "HostApplication=powershell Set-MpPreference -DisableRealtimeMonitoring $true"],
    )
    + "</Events>"
)


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("sources")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.xml").write_text(XML, encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    return store


def _hosts(store: CaseStore, logsource: dict[str, Any], detection: dict[str, Any]) -> list[str]:
    compiled = compile_rule({"title": "source", "logsource": logsource, "detection": detection})
    assert compiled.unknown_fields == []
    rows = store.execute(f"SELECT host_name FROM events_deduped WHERE {compiled.where_sql}", compiled.params).fetchall()
    return sorted(str(row[0]).split(".")[0] for row in rows)


def _service(name: str) -> dict[str, str]:
    return {"product": "windows", "service": name}


def _category(name: str) -> dict[str, str]:
    return {"product": "windows", "category": name}


@pytest.mark.parametrize(
    ("logsource", "detection", "hosts"),
    [
        (_service("appmodel-runtime"), {"s": {"EventID": 201, "ImageName": "psexec.exe"}}, ["ws01"]),
        (_service("appxpackaging-om"), {"s": {"EventID": 157, "subjectName|contains": "Example Signer"}}, ["ws02"]),
        (_service("capi2"), {"s": {"EventID": 70}}, ["ws03"]),
        (_service("certificateservicesclient-lifecycle-system"), {"s": {"EventID": 1007}}, ["ws04"]),
        (
            _service("ldap"),
            {"s": {"EventID": 30, "SearchFilter|contains": "805306368", "DistinguishedName|contains": "DC=corp"}},
            ["ws05"],
        ),
        (
            _service("smbserver-connectivity"),
            {"s": {"EventID": 4000, "ShareName|contains": "ADMIN$", "SigningUsed": "false", "EncyptionUsed": "false"}},
            ["ws06"],
        ),
        (_service("servicebus-client"), {"s": {"EventID": 40300}}, ["ws07"]),
        (_service("microsoft-servicebus-client"), {"s": {"EventID": 40300}}, ["ws07"]),
        (
            _category("file_change"),
            {"s": {"Image|endswith": "\\dns.exe", "PreviousCreationUtcTime|startswith": "2026"}},
            ["ws08"],
        ),
        (_category("file_executable_detected"), {"s": {"TargetFilename|endswith": ".sed"}}, ["ws09"]),
        (_category("sysmon_status"), {"s": {"State": "Stopped"}}, ["ws10"]),
        (_category("sysmon_status"), {"s": {"EventID": 16}}, ["ws12"]),
        (_category("sysmon_error"), {"s": {"Description|contains": "update configuration"}}, ["ws13"]),
        (_category("ps_classic_provider_start"), {"s": {"Data|contains": "Set-MpPreference"}}, ["ws14"]),
    ],
)
def test_source_selects_only_its_events(
    case: CaseStore, logsource: dict[str, str], detection: dict[str, Any], hosts: list[str]
) -> None:
    assert _hosts(case, logsource, {**detection, "condition": "s"}) == hosts


def test_service_bus_keywords_are_searched(case: CaseStore) -> None:
    found = _hosts(
        case,
        _service("servicebus-client"),
        {"s": {"EventID": [40300, 40301, 40302]}, "k": ["servicebus.example.com"], "condition": "s and k"},
    )
    assert found == ["ws07"]


def test_new_sysmon_events_get_a_category(case: CaseStore) -> None:
    rows = dict(
        case.execute(
            "SELECT event_code, any_value(event_category) FROM events WHERE log_service = 'sysmon' GROUP BY 1"
        ).fetchall()
    )
    assert rows == {"2": "file", "29": "file", "4": "host", "16": "host", "255": "host"}


def _hash_rule(count: int) -> dict[str, Any]:
    hashes = [f"MD5={index:032x}" for index in range(count)]
    return {
        "title": "many hashes",
        "logsource": _category("driver_load"),
        "detection": {"selection": {"Hashes|contains": hashes}, "condition": "selection"},
    }


def test_rule_file_with_thousands_of_values_loads(tmp_path: Path) -> None:
    folder = tmp_path / "rules"
    folder.mkdir()
    text = yaml.safe_dump(_hash_rule(6500))
    assert 256 * 1024 < len(text) < sigma.MAX_RULE_FILE_BYTES
    (folder / "hashes.yml").write_text(text, encoding="utf-8")
    rules, failures = load_rules(folder)
    assert failures == []
    assert len(rules) == 1
    assert len(rules[0].params) >= 6500


def test_rule_file_over_the_limit_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "big.yml"
    path.write_text("# " + "x" * sigma.MAX_RULE_FILE_BYTES + "\n", encoding="utf-8")
    rules, failures = load_rules(tmp_path)
    assert rules == []
    assert [failure.error for failure in failures] == ["rule file is too large"]
    with pytest.raises(RuleError, match="too large"):
        compile_rule_file(path)


def test_total_size_stops_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = yaml.safe_dump(_hash_rule(10))
    for name in ("a.yml", "b.yml", "c.yml"):
        # Written as bytes: on Windows, write_text would turn each newline into two bytes.
        (tmp_path / name).write_bytes(text.encode())
    monkeypatch.setattr(sigma, "MAX_RULE_BYTES_TOTAL", len(text.encode()) * 2)
    rules, failures = load_rules(tmp_path)
    assert len(rules) == 2
    assert len(failures) == 1
    assert failures[0].path.endswith("c.yml")
    assert "were not read" in failures[0].error
