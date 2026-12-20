"""Sigma correlation rules: counts, distinct values, sums and sequences over time.

Every event here is invented: hosts and users are made up and addresses are documentation
ranges.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from huntwright.detect.run import run_detections
from huntwright.detect.sigma import load_rules
from huntwright.ingest.run import ingest_paths
from huntwright.store import CaseStore

BASE = datetime(2026, 12, 7, 18, 0, 0)


def _logon(code: int, when: datetime, user: str, address: str, host: str = "dc01.corp.example.com") -> dict[str, Any]:
    return {
        "EventID": code,
        "Channel": "Security",
        "TimeGenerated": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Computer": host,
        "TargetUserName": user,
        "IpAddress": address,
        "LogonType": "3",
    }


def _process(when: datetime, host: str, image: str, command: str) -> dict[str, Any]:
    return {
        "EventID": 1,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeGenerated": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Computer": host,
        "Image": image,
        "CommandLine": command,
        "User": "CORP\\pat",
    }


def _connection(when: datetime, host: str, address: str, port: int) -> dict[str, Any]:
    return {
        "EventID": 3,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeGenerated": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Computer": host,
        "Image": "C:\\Tools\\sync.exe",
        "DestinationIp": address,
        "DestinationPort": port,
    }


def _events() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # Twelve failures for pat from one address in under three minutes, then a success.
    for second in range(0, 168, 14):
        rows.append(_logon(4625, BASE + timedelta(seconds=second), "pat", "203.0.113.7"))
    rows.append(_logon(4624, BASE + timedelta(minutes=4), "pat", "203.0.113.7"))
    # Three failures for lee: below any threshold here.
    for minute in (20, 21, 22):
        rows.append(_logon(4625, BASE + timedelta(minutes=minute), "lee", "198.51.100.4"))
    # One address failing against six accounts inside five minutes.
    for offset, user in enumerate(("ana", "bo", "cy", "di", "ed", "fy")):
        rows.append(_logon(4625, BASE + timedelta(minutes=40, seconds=offset * 40), user, "198.51.100.9"))
    # Ten failures for kim, two minutes apart: never five inside five minutes.
    for step in range(10):
        rows.append(_logon(4625, BASE + timedelta(minutes=60 + step * 2), "kim", "192.0.2.30"))
    # Five failures for max that straddle 18:05:00: a fixed five-minute bucket splits them.
    for second in (240, 260, 280, 310, 330):
        rows.append(_logon(4625, BASE + timedelta(minutes=100, seconds=second), "max", "192.0.2.31"))
    # Discovery commands on one host within ten minutes, net first.
    rows.append(_process(BASE + timedelta(minutes=120), "ws01.corp.example.com", "C:\\Windows\\net.exe", "net group"))
    rows.append(
        _process(BASE + timedelta(minutes=125), "ws01.corp.example.com", "C:\\Windows\\whoami.exe", "whoami /all")
    )
    # Only whoami on another host, and whoami before net on a third.
    rows.append(
        _process(BASE + timedelta(minutes=121), "ws02.corp.example.com", "C:\\Windows\\whoami.exe", "whoami /all")
    )
    rows.append(
        _process(BASE + timedelta(minutes=130), "ws03.corp.example.com", "C:\\Windows\\whoami.exe", "whoami /all")
    )
    rows.append(_process(BASE + timedelta(minutes=131), "ws03.corp.example.com", "C:\\Windows\\net.exe", "net group"))
    # Outbound connections whose ports add up past a threshold on one host only.
    for minute, port in ((150, 8443), (151, 9443), (152, 443)):
        rows.append(_connection(BASE + timedelta(minutes=minute), "ws04.corp.example.com", "203.0.113.50", port))
    rows.append(_connection(BASE + timedelta(minutes=150), "ws05.corp.example.com", "203.0.113.51", 443))
    return rows


FAILED = {
    "title": "Failed logon",
    "id": "8f1a0b62-0f4e-4a43-9a8e-000000000001",
    "name": "failed_logon",
    "logsource": {"product": "windows", "service": "security"},
    "detection": {"selection": {"EventID": 4625}, "condition": "selection"},
    "level": "low",
}
SUCCESS = {
    "title": "Successful logon",
    "name": "successful_logon",
    "logsource": {"product": "windows", "service": "security"},
    "detection": {"selection": {"EventID": 4624}, "condition": "selection"},
}
WHOAMI = {
    "title": "Whoami run",
    "name": "whoami_run",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {"selection": {"Image|endswith": "\\whoami.exe"}, "condition": "selection"},
}
NET = {
    "title": "Net run",
    "name": "net_run",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {"selection": {"Image|endswith": "\\net.exe"}, "condition": "selection"},
}
CONNECTION = {
    "title": "Outbound connection",
    "name": "outbound_connection",
    "logsource": {"product": "windows", "category": "network_connection"},
    "detection": {"selection": {"Image|endswith": "\\sync.exe"}, "condition": "selection"},
}


def _correlation(title: str, body: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "title": title,
        "id": f"corr-{title.lower().replace(' ', '-')}",
        "correlation": body,
        "level": "high",
        **extra,
    }


MANY_FAILURES = _correlation(
    "Many failed logons",
    {
        "type": "event_count",
        "rules": ["failed_logon"],
        "group-by": ["TargetUserName", "IpAddress"],
        "timespan": "5m",
        "condition": {"gte": 5},
    },
    name="many_failed_logons",
)
SPRAY = _correlation(
    "One address fails against many accounts",
    {
        "type": "value_count",
        "rules": ["8f1a0b62-0f4e-4a43-9a8e-000000000001"],
        "group-by": ["IpAddress"],
        "timespan": "5m",
        "condition": {"field": "TargetUserName", "gte": 5},
    },
)
FAILURES_THEN_SUCCESS = _correlation(
    "Failures then a success",
    {
        "type": "temporal_ordered",
        "rules": ["many_failed_logons", "successful_logon"],
        "group-by": ["TargetUserName", "IpAddress"],
        "timespan": "10m",
    },
    level="critical",
    # Keeps the burst and the success alerting on their own too.
    generate=True,
)
DISCOVERY = _correlation(
    "Discovery commands together",
    {"type": "temporal", "rules": ["net_run", "whoami_run"], "group-by": ["Computer"], "timespan": "10m"},
)
DISCOVERY_IN_ORDER = _correlation(
    "Net then whoami",
    {"type": "temporal_ordered", "rules": ["net_run", "whoami_run"], "group-by": ["Computer"], "timespan": "10m"},
)
PORT_SUM = _correlation(
    "Port total",
    {
        "type": "value_sum",
        "rules": ["outbound_connection"],
        "group-by": ["Computer"],
        "timespan": "5m",
        "condition": {"field": "DestinationPort", "gt": 10000, "lt": 20000},
    },
)


def _write(directory: Path, name: str, *documents: dict[str, Any]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(yaml.safe_dump_all(list(documents), sort_keys=False), encoding="utf-8")


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Any]]:
    root = tmp_path_factory.mktemp("correlation")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in _events()), encoding="utf-8")
    rules = root / "rules"
    _write(rules, "logons.yml", FAILED, SUCCESS, MANY_FAILURES, FAILURES_THEN_SUCCESS)
    _write(rules, "spray.yml", SPRAY)
    _write(rules, "discovery.yml", WHOAMI, NET, DISCOVERY, DISCOVERY_IN_ORDER)
    _write(rules, "ports.yml", CONNECTION, PORT_SUM)
    with CaseStore(root / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, rules)
    found: dict[str, list[Any]] = {}
    for alert in alerts:
        found.setdefault(alert.title, []).append(alert)
    found["__errors__"] = report.rule_errors
    return found


def _values(alerts: list[Any], kind: str) -> list[str]:
    return sorted({entity.value for alert in alerts for entity in alert.entities if entity.type == kind})


def test_all_rules_load(results: dict[str, list[Any]]) -> None:
    assert results["__errors__"] == []


def test_event_count_uses_a_sliding_window(results: dict[str, list[Any]]) -> None:
    alerts = results["Many failed logons"]
    # pat's burst, and max's five failures that cross a five-minute boundary. kim's ten
    # failures are spread too thin, and lee has only three.
    assert _values(alerts, "user") == ["max", "pat"]
    pat = next(alert for alert in alerts if "pat" in _values([alert], "user"))
    assert pat.evidence_count == 12
    assert pat.severity == "high"
    assert "TargetUserName pat" in pat.description and "IpAddress 203.0.113.7" in pat.description
    assert pat.source == "sigma" and pat.analytic_id == "sigma:corr-many-failed-logons"


def test_value_count_finds_one_address_against_many_accounts(results: dict[str, list[Any]]) -> None:
    alerts = results["One address fails against many accounts"]
    assert len(alerts) == 1
    assert _values(alerts, "ip") == ["198.51.100.9"]
    assert "5 distinct values" in alerts[0].description or "6 distinct values" in alerts[0].description


def test_a_chained_correlation_needs_the_burst_before_the_success(results: dict[str, list[Any]]) -> None:
    alerts = results["Failures then a success"]
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert _values(alerts, "user") == ["pat"]
    assert alerts[0].event_time is not None and alerts[0].end_time is not None
    assert alerts[0].end_time - alerts[0].event_time <= timedelta(minutes=10)


def test_temporal_and_temporal_ordered(results: dict[str, list[Any]]) -> None:
    together = results["Discovery commands together"]
    in_order = results["Net then whoami"]
    assert _values(together, "host") == ["ws01.corp.example.com", "ws03.corp.example.com"]
    assert _values(in_order, "host") == ["ws01.corp.example.com"]


def test_value_sum_with_a_range(results: dict[str, list[Any]]) -> None:
    alerts = results["Port total"]
    # 8443 + 9443 is past 10000 and under 20000; adding 443 stays inside the range.
    assert _values(alerts, "host") == ["ws04.corp.example.com"]


def test_rules_a_correlation_uses_raise_no_alerts_of_their_own(results: dict[str, list[Any]]) -> None:
    for title in ("Failed logon", "Whoami run", "Net run", "Outbound connection"):
        assert title not in results
    # The chain sets generate, so what it refers to still alerts.
    assert "Many failed logons" in results and "Successful logon" in results


def test_an_inner_correlation_feeds_only_the_chain_by_default(tmp_path: Path) -> None:
    chain = {key: value for key, value in FAILURES_THEN_SUCCESS.items() if key != "generate"}
    _write(tmp_path, "rules.yml", FAILED, SUCCESS, MANY_FAILURES, chain)
    rules, failures = load_rules(tmp_path)
    assert failures == []
    assert [rule.title for rule in rules if rule.standalone] == ["Failures then a success"]


def test_generate_keeps_the_referenced_rule_alerting(tmp_path: Path) -> None:
    _write(tmp_path, "rules.yml", WHOAMI, NET, {**DISCOVERY, "generate": True})
    rules, failures = load_rules(tmp_path)
    assert failures == []
    standalone = {rule.title for rule in rules if rule.standalone}
    assert standalone == {"Whoami run", "Net run", "Discovery commands together"}


def test_aliases_group_on_different_fields(tmp_path: Path) -> None:
    rule = _correlation(
        "Same address",
        {
            "type": "temporal",
            "rules": ["outbound_connection", "failed_logon"],
            "group-by": ["address"],
            "timespan": "1h",
            "aliases": {"address": {"outbound_connection": "DestinationIp", "failed_logon": "IpAddress"}},
        },
    )
    _write(tmp_path, "rules.yml", CONNECTION, FAILED, rule)
    rules, failures = load_rules(tmp_path)
    assert failures == []
    compiled = next(item for item in rules if item.correlation is not None)
    assert compiled.correlation is not None
    sql = [member.group_sql for member in compiled.correlation.members]
    assert sql == [["destination_ip"], ["source_ip"]]
    assert compiled.correlation.group_columns == [None]


def _body(**changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "type": "event_count",
        "rules": ["failed_logon"],
        "group-by": ["IpAddress"],
        "timespan": "5m",
        "condition": {"gte": 5},
    }
    body.update(changes)
    return {key: value for key, value in body.items() if value is not None}


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (_body(rules=["no_such_rule"]), "unknown rule"),
        # value_percentile is supported now; it needs a field like the other value types.
        (_body(type="value_percentile"), "value_percentile needs condition.field"),
        (_body(type="value_min", condition={"field": "IpAddress", "gte": 1}), "correlation type must be one of"),
        (_body(type="sliding"), "correlation type must be one of"),
        (_body(timespan=None), "timespan is required"),
        (_body(timespan="5 minutes"), "timespan must be a duration"),
        (_body(timespan="31d"), "between 1 second and 30 days"),
        (_body(timespan="5m", timeframe="10m"), "timespan and timeframe disagree"),
        (_body(condition={"over": 5}), "condition operator must be one of"),
        (_body(condition={"gte": True}), "needs a number"),
        (_body(condition=None), "event_count needs a condition"),
        (_body(condition={"gte": 5, "field": "TargetUserName"}), "takes no condition.field"),
        (_body(type="value_count"), "value_count needs condition.field"),
        (_body(**{"group-by": ["ExampleUnkeptField"]}), "is not kept by Huntwright"),
        (_body(type="temporal_ordered", rules=["failed_logon", "successful_logon"]), "takes no condition"),
        (_body(type="temporal", rules=["failed_logon"], condition=None), "needs at least two rules"),
        (_body(rules=["failed_logon", "failed_logon"]), "same rule twice"),
        (_body(rules=[f"rule_{n}" for n in range(17)]), "at most 16 rules"),
        (_body(rules="failed_logon", aliases=["IpAddress"]), "aliases must map"),
    ],
)
def test_bad_correlations_are_refused(tmp_path: Path, body: dict[str, Any], message: str) -> None:
    _write(tmp_path, "rules.yml", FAILED, SUCCESS, _correlation("Bad", body))
    rules, failures = load_rules(tmp_path)
    assert [failure.error for failure in failures if message in failure.error], failures
    assert all(rule.correlation is None for rule in rules)
    # A rule a refused correlation named still raises alerts of its own.
    assert all(rule.standalone for rule in rules)


def test_chains_must_group_by_what_the_inner_correlation_groups_by(tmp_path: Path) -> None:
    outer = _correlation(
        "Outer",
        {
            "type": "temporal_ordered",
            "rules": ["many_failed_logons", "successful_logon"],
            "group-by": ["Computer"],
            "timespan": "10m",
        },
    )
    _write(tmp_path, "rules.yml", FAILED, SUCCESS, MANY_FAILURES, outer)
    _, failures = load_rules(tmp_path)
    assert any("is not one correlation" in failure.error for failure in failures)


def test_loops_and_failed_inner_correlations_are_refused(tmp_path: Path) -> None:
    first = _correlation(
        "First",
        {"type": "event_count", "rules": ["second"], "timespan": "5m", "condition": {"gte": 2}},
        name="first",
    )
    second = _correlation(
        "Second",
        {"type": "event_count", "rules": ["first"], "timespan": "5m", "condition": {"gte": 2}},
        name="second",
    )
    broken = _correlation("Broken", {"type": "event_count", "rules": ["failed_logon"], "timespan": "5m"}, name="broken")
    uses_broken = _correlation(
        "Uses broken", {"type": "event_count", "rules": ["broken"], "timespan": "5m", "condition": {"gte": 2}}
    )
    _write(tmp_path, "rules.yml", FAILED, first, second, broken, uses_broken)
    rules, failures = load_rules(tmp_path)
    errors = " | ".join(failure.error for failure in failures)
    assert "loop" in errors
    assert "failed to load" in errors
    assert [rule.title for rule in rules] == ["Failed logon"]


def test_a_count_rule_cannot_feed_a_correlation(tmp_path: Path) -> None:
    counted = {
        **FAILED,
        "detection": {"selection": {"EventID": 4625}, "timeframe": "5m", "condition": "selection | count() > 3"},
    }
    _write(tmp_path, "rules.yml", counted, MANY_FAILURES)
    _, failures = load_rules(tmp_path)
    assert any("uses count()" in failure.error for failure in failures)


def test_too_many_documents_are_refused(tmp_path: Path) -> None:
    _write(tmp_path, "rules.yml", *[{**WHOAMI, "name": f"whoami_{n}"} for n in range(65)])
    rules, failures = load_rules(tmp_path)
    assert rules == []
    assert any("more than 64 documents" in failure.error for failure in failures)


def test_a_bad_document_does_not_hide_the_others(tmp_path: Path) -> None:
    _write(tmp_path, "rules.yml", WHOAMI, {"title": "No detection"}, NET)
    rules, failures = load_rules(tmp_path)
    assert sorted(rule.title for rule in rules) == ["Net run", "Whoami run"]
    assert [failure.path.endswith("rules.yml#2") for failure in failures] == [True]


def test_a_correlation_over_too_many_matches_fails_loudly(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import huntwright.detect.sigma_correlation as module

    monkeypatch.setattr(module, "HIT_LIMIT", 3)
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in _events()[:13]), encoding="utf-8")
    rules = tmp_path / "rules"
    _write(rules, "rules.yml", FAILED, MANY_FAILURES)
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, rules)
    assert any("matched more than 3 events" in item["error"] for item in report.rule_errors)
    assert not [alert for alert in alerts if alert.title == "Many failed logons"]


def _over_ports(title: str, kind: str, condition: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = {"type": kind, "rules": ["outbound_connection"], "group-by": ["Computer"], "timespan": "5m"}
    body["condition"] = condition if kind == "event_count" else {"field": "DestinationPort", **condition}
    return _correlation(title, body)


def _aggregated(title: str, aggregation: str) -> dict[str, Any]:
    """Smallest and largest values are written as a condition on the rule itself."""
    detection = {**CONNECTION["detection"], "condition": f"selection | {aggregation}", "timeframe": "5m"}
    return {"title": title, "logsource": CONNECTION["logsource"], "detection": detection, "level": "high"}


def test_values_leave_the_window_when_they_are_older_than_the_timespan(tmp_path: Path) -> None:
    low, high = "ws10.corp.example.com", "ws11.corp.example.com"
    rows = [
        # Two small ports together, then two large ones ten minutes later.
        _connection(BASE, low, "203.0.113.50", 443),
        _connection(BASE + timedelta(minutes=1), low, "203.0.113.50", 443),
        _connection(BASE + timedelta(minutes=10), low, "203.0.113.50", 9000),
        _connection(BASE + timedelta(minutes=11), low, "203.0.113.50", 9000),
        # One large port, then a small one ten minutes later.
        _connection(BASE, high, "203.0.113.51", 9000),
        _connection(BASE + timedelta(minutes=10), high, "203.0.113.51", 443),
    ]
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    rules = tmp_path / "rules"
    _write(
        rules,
        "ports.yml",
        CONNECTION,
        _over_ports("Sum is exactly two small ports", "value_sum", {"eq": 886}),
        # Each of these holds on the first host only once its early small ports have left the window.
        _over_ports("Average is large", "value_avg", {"gte": 5000}),
        _aggregated("Smallest is large", "min(DestinationPort) by Computer > 5000"),
        # And this one on the second host only once its early large port has left.
        _aggregated("Largest is small", "max(DestinationPort) by Computer < 1000"),
        _over_ports("Not a lone connection", "event_count", {"neq": 1}),
        # A field that holds no numbers has no sum, so this never holds.
        _correlation(
            "Sum of a text field",
            {
                "type": "value_sum",
                "rules": ["outbound_connection"],
                "group-by": ["Computer"],
                "timespan": "5m",
                "condition": {"field": "Image", "gte": 0},
            },
        ),
    )
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, rules)
    assert report.rule_errors == []
    hosts: dict[str, list[str]] = {}
    for alert in alerts:
        hosts.setdefault(alert.title, []).extend(_values([alert], "host"))
    # A host is named once for each time the condition came to hold, so twice for the pairs.
    assert {title: sorted(set(found)) for title, found in hosts.items()} == {
        "Sum is exactly two small ports": [low],
        "Average is large": [low, high],
        "Smallest is large": [low, high],
        "Largest is small": [low, high],
        "Not a lone connection": [low],
    }
