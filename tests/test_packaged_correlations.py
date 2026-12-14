"""The correlation rules shipped with Tracewright, run against invented events.

Every host, account and key here is made up. Addresses are documentation ranges and the
AWS account is the documentation example account.
"""

from __future__ import annotations

import json
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml

from tracewright.detect.run import load_rule_dirs, packaged_rules_dir, run_detections
from tracewright.identity import IdentityResolver
from tracewright.ingest.run import ingest_paths
from tracewright.report import render_markdown
from tracewright.store import CaseStore
from tracewright.tuning import TuningError, apply_tuning, parse_tuning

BASE = datetime(2026, 12, 7, 9, 0, 0)
ACCOUNT = "111122223333"
DISCOVERY = "Burst of discovery commands on one host"
FANOUT = "One account logged on to many hosts over the network"
DENIED = "Many different AWS API calls denied for one IAM user"
BASE_TITLES = {
    "Host discovery command started",
    "Network logon to a Windows host",
    "AWS API call denied for an IAM user or root",
}


def _stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def _process(when: datetime, host: str, image: str, parent: str | None = None) -> dict[str, Any]:
    row: dict[str, Any] = {
        "EventID": 1,
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "TimeGenerated": _stamp(when),
        "Computer": host,
        "Image": image,
        "CommandLine": image.rsplit("\\", 1)[-1].rsplit("/", 1)[-1],
        "User": "CORP\\pat",
    }
    if parent:
        row["ParentImage"] = parent
    return row


def _logon(when: datetime, user: str, host: str, logon_type: str = "3") -> dict[str, Any]:
    return {
        "EventID": 4624,
        "Channel": "Security",
        "TimeGenerated": _stamp(when),
        "Computer": host,
        "TargetUserName": user,
        "IpAddress": "192.0.2.50",
        "LogonType": logon_type,
    }


def _denied(when: datetime, user: str, action: str, error: str = "AccessDenied", role: bool = False) -> dict[str, Any]:
    if role:
        identity: dict[str, Any] = {
            "type": "AssumedRole",
            "principalId": f"AROAEXAMPLE:{user}",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/posture-scanner/{user}",
            "accountId": ACCOUNT,
        }
    else:
        identity = {
            "type": "IAMUser",
            "principalId": "AIDAEXAMPLE",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
            "accountId": ACCOUNT,
            "userName": user,
        }
    record: dict[str, Any] = {
        "eventVersion": "1.08",
        "userIdentity": identity,
        "eventTime": _stamp(when),
        "eventSource": "iam.amazonaws.com",
        "eventName": action,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.40",
        "userAgent": "aws-cli/2.15.0",
        "eventType": "AwsApiCall",
        "readOnly": True,
        "recipientAccountId": ACCOUNT,
    }
    if error:
        record["errorCode"] = error
        record["errorMessage"] = "not authorized"
    return record


WINDOWS_TOOLS = ("whoami", "net", "ipconfig", "systeminfo", "tasklist", "nltest")
AWS_ACTIONS = (
    "ListUsers",
    "ListRoles",
    "ListPolicies",
    "GetAccountAuthorizationDetails",
    "ListBuckets",
    "DescribeInstances",
    "ListSecrets",
    "GetCallerIdentity",
    "ListAccessKeys",
)


def _events() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    # ws01: four different tools inside four minutes, from a shell.
    shell = "C:\\Windows\\System32\\cmd.exe"
    for step, tool in enumerate(WINDOWS_TOOLS[:4]):
        image = f"C:\\Windows\\System32\\{tool}.exe"
        rows.append(_process(BASE + timedelta(minutes=step), "ws01.corp.example.com", image, shell))
    # vm01: the Azure guest agent runs four tools of its own. It does not count.
    agent = "C:\\WindowsAzure\\GuestAgent\\WindowsAzureGuestAgent.exe"
    for step, tool in enumerate(("ipconfig", "route", "arp", "netstat")):
        image = f"C:\\Windows\\System32\\{tool}.exe"
        rows.append(_process(BASE + timedelta(seconds=step), "vm01.corp.example.com", image, agent))
    # ws02: three different tools, one run twice. Repeats are not new tools.
    for step, tool in enumerate(("whoami", "net", "net", "ipconfig")):
        rows.append(
            _process(BASE + timedelta(minutes=step), "ws02.corp.example.com", f"C:\\Windows\\System32\\{tool}.exe")
        )
    # ws03: six different tools, but twelve minutes apart.
    for step, tool in enumerate(WINDOWS_TOOLS):
        rows.append(
            _process(BASE + timedelta(minutes=12 * step), "ws03.corp.example.com", f"C:\\Windows\\System32\\{tool}.exe")
        )
    # ws04: ordinary programs do not count.
    for step, tool in enumerate(("notepad", "calc", "mspaint", "write", "whoami")):
        rows.append(
            _process(BASE + timedelta(minutes=step), "ws04.corp.example.com", f"C:\\Windows\\System32\\{tool}.exe")
        )
    # lnx01: four Unix tools by path.
    for step, tool in enumerate(("whoami", "id", "uname", "hostname")):
        rows.append(_process(BASE + timedelta(minutes=step), "lnx01.corp.example.com", f"/usr/bin/{tool}"))

    # pat: eight hosts in under half an hour.
    for step in range(8):
        rows.append(_logon(BASE + timedelta(minutes=3 * step), "pat", f"srv{step:02d}.corp.example.com"))
    # lee: seven hosts, one short of the threshold, with repeat logons that add no hosts.
    for step in range(14):
        rows.append(_logon(BASE + timedelta(minutes=step), "lee", f"srv{step % 7:02d}.corp.example.com"))
    # kim: eight hosts, but spread over two hours.
    for step in range(8):
        rows.append(_logon(BASE + timedelta(minutes=15 * step), "kim", f"srv{step:02d}.corp.example.com"))
    # A computer account and anonymous logons reach every host all day.
    for step in range(10):
        rows.append(_logon(BASE + timedelta(minutes=step), "WS09$", f"srv{step:02d}.corp.example.com"))
        rows.append(_logon(BASE + timedelta(minutes=step), "ANONYMOUS LOGON", f"srv{step:02d}.corp.example.com"))
    # ana: eight hosts at the keyboard (type 2), which is not a network logon.
    for step in range(8):
        rows.append(_logon(BASE + timedelta(minutes=step), "ana", f"srv{step:02d}.corp.example.com", "2"))

    # build-bot: nine different denied actions in four and a half minutes.
    for step, action in enumerate(AWS_ACTIONS):
        error = "AccessDeniedException" if action == "ListSecrets" else "AccessDenied"
        rows.append(_denied(BASE + timedelta(seconds=30 * step), "build-bot", action, error))
    # dev-ana: one action denied twelve times.
    for step in range(12):
        rows.append(_denied(BASE + timedelta(seconds=20 * step), "dev-ana", "ListBuckets"))
    # dev-bo: seven different denied actions, then the same nine allowed.
    for step, action in enumerate(AWS_ACTIONS[:7]):
        rows.append(_denied(BASE + timedelta(seconds=30 * step), "dev-bo", action))
    for step, action in enumerate(AWS_ACTIONS):
        rows.append(_denied(BASE + timedelta(minutes=5, seconds=10 * step), "dev-bo", action, error=""))
    # A scanner's role session is refused all nine every day. Role sessions do not count.
    for step, action in enumerate(AWS_ACTIONS):
        rows.append(_denied(BASE + timedelta(seconds=15 * step), "scan-20261207", action, role=True))
    return rows


@pytest.fixture(scope="module")
def found(tmp_path_factory: pytest.TempPathFactory) -> dict[str, list[Any]]:
    root = tmp_path_factory.mktemp("packaged-correlations")
    logs = root / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in _events()), encoding="utf-8")
    with CaseStore(root / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, packaged_rules_dir())
    result: dict[str, list[Any]] = {}
    for alert in alerts:
        result.setdefault(alert.title, []).append(alert)
    result["__errors__"] = report.rule_errors
    return result


def _values(alerts: list[Any], kind: str) -> list[str]:
    return sorted({entity.value for alert in alerts for entity in alert.entities if entity.type == kind})


def test_packaged_correlations_load_without_failures() -> None:
    rules, failures = load_rule_dirs([packaged_rules_dir()])
    assert failures == []
    correlations = {rule.title for rule in rules if rule.correlation is not None}
    assert {DISCOVERY, FANOUT, DENIED} <= correlations


def test_no_rule_errors(found: dict[str, list[Any]]) -> None:
    assert found["__errors__"] == []


def test_base_rules_raise_no_alerts_alone(found: dict[str, list[Any]]) -> None:
    assert not BASE_TITLES & set(found)


def test_discovery_burst_fires_only_for_close_distinct_tools(found: dict[str, list[Any]]) -> None:
    alerts = found[DISCOVERY]
    assert _values(alerts, "host") == ["lnx01.corp.example.com", "ws01.corp.example.com"]
    for alert in alerts:
        assert alert.severity == "medium"
        assert alert.evidence_count == 4
        assert "T1082" in alert.techniques


def test_logon_fanout_needs_eight_hosts_in_thirty_minutes(found: dict[str, list[Any]]) -> None:
    alerts = found[FANOUT]
    assert len(alerts) == 1
    assert "pat" in _values(alerts, "user")
    assert alerts[0].evidence_count == 8
    assert alerts[0].tactics == ["lateral-movement"]


def test_denied_enumeration_needs_many_different_actions(found: dict[str, list[Any]]) -> None:
    alerts = found[DENIED]
    assert len(alerts) == 1
    assert "build-bot" in _values(alerts, "user")
    assert alerts[0].evidence_count == 9
    assert not any("scan-20261207" in value for value in _values(alerts, "user"))


def test_user_identity_type_is_read_from_cloudtrail(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "roles.yml").write_text(
        "title: Denied role session call\n"
        "logsource: {product: aws, service: cloudtrail}\n"
        "detection:\n"
        "  selection: {userIdentity.type: AssumedRole, errorCode: AccessDenied}\n"
        "  condition: selection\n",
        encoding="utf-8",
    )
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = [_denied(BASE, "scan-1", "ListUsers", role=True), _denied(BASE, "dev-cy", "ListUsers")]
    (logs / "trail.json").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, rules)
    assert report.rule_errors == []
    hits = [alert for alert in alerts if alert.title == "Denied role session call"]
    assert len(hits) == 1
    assert any("scan-1" in value for value in _values(hits, "user"))


def test_each_packaged_correlation_file_loads_on_its_own(tmp_path: Path) -> None:
    # Each shipped correlation keeps its base rule in the same file, so a copy of one file
    # into another rules directory still loads whole.
    for path in sorted(packaged_rules_dir().glob("correlation_*.yml")):
        copy = tmp_path / path.stem
        copy.mkdir()
        (copy / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        rules, failures = load_rule_dirs([copy])
        assert failures == [], path.name
        assert any(rule.correlation is not None for rule in rules), path.name


# Tuning a correlation's threshold and timespan.


def _tuned(root: Path, text: str) -> tuple[dict[str, list[Any]], Any]:
    logs = root / "logs"
    logs.mkdir(exist_ok=True)
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in _events()), encoding="utf-8")
    with CaseStore(root / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, packaged_rules_dir(), parse_tuning(yaml.safe_load(text)))
    result: dict[str, list[Any]] = {}
    for alert in alerts:
        result.setdefault(alert.title, []).append(alert)
    return result, report


def test_tuning_raises_a_correlation_threshold(tmp_path: Path) -> None:
    found, report = _tuned(tmp_path, "correlations:\n  sigma:tw-corr-logon-fanout:\n    condition: {gte: 9}\n")
    assert FANOUT not in found
    assert report.tuning is None  # parse_tuning keeps no file name or hash, as with other entries
    # The other shipped correlations keep their defaults.
    assert len(found[DENIED]) == 1


def test_tuning_lowers_a_threshold_and_widens_a_timespan(tmp_path: Path) -> None:
    text = "correlations:\n  sigma:TW-CORR-LOGON-FANOUT:\n    condition: {gte: 7}\n    timespan: 3h\n"
    found, _report = _tuned(tmp_path, text)
    # lee reaches seven hosts in fourteen minutes, kim eight hosts over almost two hours.
    assert _values(found[FANOUT], "user") == ["kim", "lee", "pat"]


def test_tuning_report_lists_changed_correlations(tmp_path: Path) -> None:
    tuning = parse_tuning(
        {"correlations": {"sigma:tw-corr-discovery-burst": {"timespan": "30m", "condition": {"gte": 5, "lt": 9.5}}}}
    )
    _alerts, tuning_report = apply_tuning([], tuning, IdentityResolver(), date(2026, 12, 14))
    assert tuning_report.as_dict()["correlations"] == {
        "sigma:tw-corr-discovery-burst": {"timespan_seconds": 1800, "condition": {"gte": 5, "lt": 9.5}}
    }
    markdown = render_markdown_tuning({"correlations": tuning_report.as_dict()["correlations"]})
    assert "Correlation rules the file changed: sigma:tw-corr-discovery-burst" in markdown


def render_markdown_tuning(tuning: dict[str, Any]) -> str:
    report = {
        "events": 0,
        "deduped_events": 0,
        "alerts": 0,
        "chains": 0,
        "first_event": None,
        "last_event": None,
        "tuning": {"path": "tuning.yml", "sha256": "0" * 64, **tuning},
    }
    try:
        return render_markdown(report)
    except KeyError as exc:  # pragma: no cover - names the report key the test must add
        raise AssertionError(f"render_markdown needs {exc}") from exc


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({"TW-SPRAY-002": {"timespan": "5m"}}, "must be a Sigma correlation rule"),
        ({"sigma:x": {}}, "needs a timespan, a condition, or both"),
        ({"sigma:x": {"window": "5m"}}, "unknown keys: window"),
        ({"sigma:x": "5m"}, "must be a mapping"),
        ({"sigma:x": {"timespan": "5 weeks"}}, "timespan must be a duration"),
        ({"sigma:x": {"timespan": "31d"}}, "between 1 second and 30 days"),
        ({"sigma:x": {"condition": {"field": "host.name", "gte": 3}}}, "condition.field comes from the rule"),
        ({"sigma:x": {"condition": {"atleast": 3}}}, "condition operator must be one of"),
        ({"sigma:x": {"condition": {"gte": "3"}}}, "condition gte needs a number"),
        ({"sigma:x": {"condition": {"gte": True}}}, "condition gte needs a number"),
        ({"sigma:x": {"condition": {"gte": float("nan")}}}, "out of range"),
        ({"sigma:x": {"condition": {}}}, "needs an operator"),
        ({"sigma:x": {"condition": [3]}}, "must map an operator"),
    ],
)
def test_bad_correlation_entries_are_refused(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(TuningError, match=message):
        parse_tuning({"correlations": entry})


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("correlations:\n  sigma:tw-corr-no-such-rule:\n    timespan: 5m\n", "names no rule that loaded"),
        ("correlations:\n  sigma:tw-lsass-access:\n    timespan: 5m\n", "is not a correlation"),
    ],
)
def test_entries_naming_no_correlation_stop_detection_before_the_case_changes(
    tmp_path: Path, text: str, message: str
) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "events.json").write_text("".join(json.dumps(row) + "\n" for row in _events()), encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        _report, alerts = run_detections(store, packaged_rules_dir())
        before = store.execute("SELECT count(*) FROM alerts").fetchone()
        with pytest.raises(TuningError, match=message):
            run_detections(store, packaged_rules_dir(), parse_tuning(yaml.safe_load(text)))
        assert store.execute("SELECT count(*) FROM alerts").fetchone() == before
    assert alerts


def test_temporal_ordered_correlations_take_no_tuned_condition(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "ordered.yml").write_text(
        "title: Whoami\nname: who\nlogsource: {category: process_creation}\n"
        "detection: {selection: {Image|endswith: '\\\\whoami.exe'}, condition: selection}\n"
        "---\n"
        "title: Net\nname: net\nlogsource: {category: process_creation}\n"
        "detection: {selection: {Image|endswith: '\\\\net.exe'}, condition: selection}\n"
        "---\n"
        "title: Whoami then net\nid: tw-test-ordered\n"
        "correlation: {type: temporal_ordered, rules: [who, net], group-by: [Computer], timespan: 5m}\n",
        encoding="utf-8",
    )
    tuning = parse_tuning({"correlations": {"sigma:tw-test-ordered": {"condition": {"gte": 1}}}})
    with CaseStore(tmp_path / "case.duckdb") as store, pytest.raises(TuningError, match="takes no condition"):
        run_detections(store, rules, tuning)
    # A timespan alone is accepted.
    tuning = parse_tuning({"correlations": {"sigma:tw-test-ordered": {"timespan": "1h"}}})
    with CaseStore(tmp_path / "case.duckdb") as store:
        report, _alerts = run_detections(store, rules, tuning)
    assert report.rule_errors == []
