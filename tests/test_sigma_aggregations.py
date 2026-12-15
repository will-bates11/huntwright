"""Older Sigma aggregations and value_percentile correlations, on invented events."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from tracewright.detect.run import run_detections
from tracewright.detect.sigma import RuleError, compile_rule, load_rules
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

BASE = datetime(2026, 12, 7, 18, 0, 0)
SECURITY = {"product": "windows", "service": "security"}


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _logon(when: datetime, user: str, address: str) -> dict[str, Any]:
    return {
        "EventID": 4625,
        "Channel": "Security",
        "TimeGenerated": _stamp(when),
        "Computer": "dc01.corp.example.com",
        "TargetUserName": user,
        "IpAddress": address,
        "LogonType": "3",
    }


def _process(when: datetime, host: str, image: str) -> dict[str, Any]:
    return {
        "EventID": 1,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeGenerated": _stamp(when),
        "Computer": host,
        "Image": image,
        "CommandLine": image,
        "User": "CORP\\pat",
    }


def _connection(when: datetime, host: str, port: int) -> dict[str, Any]:
    return {
        "EventID": 3,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeGenerated": _stamp(when),
        "Computer": host,
        "Image": "C:\\Tools\\sync.exe",
        "DestinationIp": "203.0.113.50",
        "DestinationPort": port,
    }


def _events() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # Twelve failures for pat in under three minutes.
    for second in range(0, 168, 14):
        rows.append(_logon(BASE + timedelta(seconds=second), "pat", "203.0.113.7"))
    # Ten failures for kim, two minutes apart: never five inside five minutes.
    for step in range(10):
        rows.append(_logon(BASE + timedelta(minutes=20 + step * 2), "kim", "192.0.2.30"))
    # One address failing against six accounts, hours apart: no timeframe means the whole case.
    for offset, user in enumerate(("ana", "bo", "cy", "di", "ed", "fy")):
        rows.append(_logon(BASE + timedelta(hours=1 + offset * 3), user, "198.51.100.9"))
    # Three failures from another address, two of them for the service account the rule filters.
    for minute, user in ((70, "svc-backup"), (71, "svc-backup"), (72, "lee")):
        rows.append(_logon(BASE + timedelta(minutes=minute), user, "198.51.100.4"))
    # Ports on two hosts, for sum, avg, min and max.
    for minute, port in ((150, 8443), (151, 9443), (152, 443)):
        rows.append(_connection(BASE + timedelta(minutes=minute), "ws04.corp.example.com", port))
    rows.append(_connection(BASE + timedelta(minutes=150), "ws05.corp.example.com", 443))
    # Twenty runs of one program on ws06, then one run of a program seen nowhere else.
    for minute in range(20):
        rows.append(_process(BASE + timedelta(minutes=200 + minute), "ws06.corp.example.com", "C:\\Windows\\tasks.exe"))
    rows.append(_process(BASE + timedelta(minutes=230), "ws06.corp.example.com", "C:\\Users\\Public\\odd.exe"))
    # The rare program run first on ws07: at that moment it is all ws07 has run.
    rows.append(_process(BASE + timedelta(minutes=200), "ws07.corp.example.com", "C:\\Users\\Public\\odd.exe"))
    for minute in range(1, 6):
        rows.append(_process(BASE + timedelta(minutes=200 + minute), "ws07.corp.example.com", "C:\\Windows\\tasks.exe"))
    return rows


def _rule(rule_id: str, condition: str, logsource: dict[str, str] | None = None, **detection: Any) -> dict[str, Any]:
    selections = detection.pop("selections", {"selection": {"EventID": 4625}})
    return {
        "title": rule_id.replace("-", " "),
        "id": rule_id,
        "logsource": logsource or SECURITY,
        "detection": {**selections, "condition": condition, **detection},
        "level": "medium",
    }


CONNECTIONS = {"product": "windows", "category": "network_connection"}
PROCESSES = {"product": "windows", "category": "process_creation"}
SYNC = {"selection": {"Image|endswith": "\\sync.exe"}}

RULES = [
    _rule("agg-accounts-per-address", "selection | count(TargetUserName) by IpAddress > 4"),
    _rule("agg-burst-per-account", "selection | count() by TargetUserName >= 5", timeframe="5m"),
    _rule(
        "agg-filtered",
        "selection and not filter | count() by IpAddress > 1",
        selections={"selection": {"EventID": 4625}, "filter": {"TargetUserName|startswith": "svc-"}},
    ),
    _rule("agg-port-sum", "selection | sum(DestinationPort) by Computer > 18000", CONNECTIONS, selections=SYNC),
    _rule("agg-port-avg", "selection | avg(DestinationPort) by Computer > 6000", CONNECTIONS, selections=SYNC),
    _rule("agg-port-max", "selection | max(DestinationPort) by Computer > 9000", CONNECTIONS, selections=SYNC),
    _rule("agg-port-min", "selection | min(DestinationPort) by Computer >= 8000", CONNECTIONS, selections=SYNC),
    _rule(
        "agg-processes",
        "selection",
        PROCESSES,
        selections={"selection": {"Image|startswith": "C:\\"}},
    )
    | {"name": "any_process"},
    {
        "title": "Rare program on a host",
        "id": "corr-rare-program",
        "correlation": {
            "type": "value_percentile",
            "rules": ["any_process"],
            "group-by": ["Computer"],
            "timespan": "1d",
            "condition": {"field": "Image", "lte": 10},
        },
        "level": "high",
    },
]


@pytest.fixture(scope="module")
def alerts(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Any]]:
    root = tmp_path_factory.mktemp("aggregation")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in _events()), encoding="utf-8")
    rules = root / "rules"
    rules.mkdir()
    (rules / "rules.yml").write_text(yaml.safe_dump_all(RULES, sort_keys=False), encoding="utf-8")
    with CaseStore(root / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, found = run_detections(store, rules)
    grouped: dict[str, list[Any]] = {"__errors__": report.rule_errors, "__partial__": report.partial_rules}
    for alert in found:
        grouped.setdefault(alert.analytic_id.removeprefix("sigma:"), []).append(alert)
    return grouped


def _values(found: list[Any], kind: str) -> list[str]:
    return sorted({entity.value for alert in found for entity in alert.entities if entity.type == kind})


def test_every_rule_loads(alerts: dict[str, list[Any]]) -> None:
    assert alerts["__errors__"] == []


def test_count_of_a_field_without_a_timeframe_spans_the_case(alerts: dict[str, list[Any]]) -> None:
    found = alerts["agg-accounts-per-address"]
    # The six accounts are fifteen hours apart; Sigma without a timeframe means the whole search.
    assert _values(found, "ip") == ["198.51.100.9"]
    assert len(found) == 1 and found[0].evidence_count == 6
    assert "6 distinct values for IpAddress 198.51.100.9" in found[0].description


def test_count_by_a_field_in_a_timeframe_slides(alerts: dict[str, list[Any]]) -> None:
    found = alerts["agg-burst-per-account"]
    assert _values(found, "user") == ["pat"]
    assert found[0].evidence_count == 12


def test_a_filter_before_the_pipe_is_applied(alerts: dict[str, list[Any]]) -> None:
    found = alerts["agg-filtered"]
    # 198.51.100.4 has three failures, but two are for the filtered service account.
    assert "198.51.100.4" not in _values(found, "ip")
    assert {"203.0.113.7", "192.0.2.30", "198.51.100.9"} <= set(_values(found, "ip"))


@pytest.mark.parametrize(
    ("rule_id", "metric"),
    [
        ("agg-port-sum", "18329 total"),
        ("agg-port-avg", "average"),
        ("agg-port-max", "9443 maximum"),
        ("agg-port-min", "8443 minimum"),
    ],
)
def test_numeric_aggregations_name_only_the_host_that_crossed(
    alerts: dict[str, list[Any]], rule_id: str, metric: str
) -> None:
    found = alerts[rule_id]
    assert _values(found, "host") == ["ws04.corp.example.com"]
    assert metric in found[0].description


def test_min_stops_firing_once_a_low_value_arrives(alerts: dict[str, list[Any]]) -> None:
    found = alerts["agg-port-min"]
    # 8443 then 9443 keep the minimum at 8443; port 443 at 18:32 drops it below the threshold.
    assert len(found) == 1 and found[0].evidence_count == 2


def test_the_rule_behind_an_aggregation_raises_no_alerts_of_its_own(alerts: dict[str, list[Any]]) -> None:
    assert not any(key.endswith(":events") for key in alerts)


def test_value_percentile_finds_the_rare_event(alerts: dict[str, list[Any]]) -> None:
    found = alerts["corr-rare-program"]
    # odd.exe is 1 of 21 runs on ws06. On ws07 it ran first, when it was all the host had run.
    assert _values(found, "host") == ["ws06.corp.example.com"]
    assert len(found) == 1 and found[0].evidence_count == 1
    assert "4.7619 percent of events had this value" in found[0].description


def test_the_rule_a_percentile_reads_still_feeds_only_the_correlation(alerts: dict[str, list[Any]]) -> None:
    assert "agg-processes" not in alerts


@pytest.mark.parametrize(
    ("condition", "message"),
    [
        ("selection | sum() > 5", "sum() needs a field"),
        ("selection | count() > 1 | count() > 2", "one aggregation"),
        ("selection | count() by ExampleUnkeptField > 2", "is not kept by Tracewright"),
        ("missing | count() > 2", "unknown selection"),
        ("| count() > 2", "needs a condition before the pipe"),
    ],
)
def test_bad_aggregations_are_refused(condition: str, message: str) -> None:
    with pytest.raises(RuleError, match=re.escape(message)):
        compile_rule(_rule("bad", condition))


def test_min_and_max_cannot_be_named_in_a_correlation_rule_file(tmp_path: Path) -> None:
    body = {"type": "value_max", "rules": ["failed"], "timespan": "5m", "condition": {"field": "IpAddress", "gt": 1}}
    documents = [_rule("failed", "selection") | {"name": "failed"}, {"title": "max", "correlation": body}]
    (tmp_path / "rules.yml").write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    _rules, failures = load_rules(tmp_path)
    assert any("correlation type must be one of" in failure.error for failure in failures)


def test_a_long_condition_is_matched_quickly() -> None:
    # Whitespace before a pipe used to be the costly case for a pattern that matched the
    # whole condition; the match now reads only the text after the last pipe.
    import time

    started = time.monotonic()
    with pytest.raises(RuleError):
        compile_rule(_rule("long", "selection" + " " * 200_000 + "|" + " " * 200_000 + "x"))
    assert time.monotonic() - started < 5
