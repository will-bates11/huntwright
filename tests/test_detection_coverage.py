"""Coverage for session-based analytics, Windows normalization, new analytics and alert folding.

Every value in this module is invented. Nothing here is copied from a dataset.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect import run as detect_run
from tracewright.detect.run import (
    StoredAlert,
    _alert,
    _drop_covered_credential_bursts,
    collapse_recurring,
    packaged_rules_dir,
    run_detections,
)
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.models import Entity
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 0, 0, 0)


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _signin(when: datetime, upn: str, ip: str, code: str) -> dict:
    return {
        "TimeGenerated": _iso(when),
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "ResultType": code,
        "UserPrincipalName": upn,
        "IPAddress": ip,
        "AppDisplayName": "Office 365",
    }


def _ticket(when: datetime, requester: str, service: str, enc: str) -> dict:
    return {
        "TimeGenerated": _iso(when),
        "EventID": 4769,
        "Computer": "DC01",
        "Channel": "Security",
        "TargetUserName": f"{requester}@EXAMPLE.TEST",
        "ServiceName": service,
        "TicketEncryptionType": enc,
        "IpAddress": "::ffff:10.1.2.3",
        "Status": "0x0",
    }


def _graph(when: datetime, path: str, oid: str, ip: str) -> dict:
    return {
        "TimeGenerated": _iso(when),
        "RequestMethod": "GET",
        "RequestUri": f"https://graph.microsoft.com/v1.0{path}",
        "ResponseStatusCode": 200,
        "IpAddress": ip,
        "UserId": oid,
        "AppId": "00000000-0000-4000-8000-00000000aaaa",
    }


def _process(when: datetime, host: str, name: str, command: str, parent: str) -> dict:
    return {
        "Timestamp": _iso(when),
        "DeviceName": host,
        "ActionType": "ProcessCreated",
        "AccountName": "svc",
        "FileName": name,
        "ProcessCommandLine": command,
        "InitiatingProcessFileName": parent,
    }


def _by(alerts: list[StoredAlert], analytic: str) -> list[StoredAlert]:
    return [alert for alert in alerts if alert.analytic_id == analytic]


def _values(alert: StoredAlert, kind: str) -> set[str]:
    return {entity.value for entity in alert.entities if entity.type == kind}


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    logs = tmp_path_factory.mktemp("logs")
    signins: list[dict] = []
    # Same address sprays twice, two days apart. Whole-case grouping saw one 2-day span.
    for burst_day in (0, 2):
        start = DAY + timedelta(days=burst_day, hours=21)
        for index in range(22):
            signins.append(
                _signin(start + timedelta(seconds=10 * index), f"u{index}@example.test", "203.0.113.10", "50126")
            )
    # MFA interrupts from a shared office address are not password failures.
    for index in range(40):
        when = DAY + timedelta(hours=9, seconds=20 * index)
        signins.append(_signin(when, f"staff{index % 12}@example.test", "192.0.2.10", "50074"))
    # Slow spray: one failure every 30 minutes for 12 accounts, never a success.
    for index in range(12):
        when = DAY + timedelta(days=1, minutes=30 * index)
        signins.append(_signin(when, f"slow{index}@example.test", "203.0.113.30", "50126"))
    # Same pattern from an address that also has a success: not reported by the slow spray analytic.
    for index in range(12):
        when = DAY + timedelta(days=1, minutes=30 * index)
        signins.append(_signin(when, f"mixed{index}@example.test", "203.0.113.31", "50126"))
    signins.append(_signin(DAY + timedelta(days=1, hours=8), "mixed0@example.test", "203.0.113.31", "0"))
    # MFA fatigue: four denials then success for one user; three denials for another.
    for index in range(4):
        signins.append(
            _signin(DAY + timedelta(hours=3, minutes=index), "fatigued@example.test", "203.0.113.40", "500121")
        )
    signins.append(_signin(DAY + timedelta(hours=3, minutes=5), "fatigued@example.test", "203.0.113.40", "0"))
    for index in range(3):
        signins.append(_signin(DAY + timedelta(hours=4, minutes=index), "short@example.test", "203.0.113.41", "500121"))
    _write(logs / "SigninLogs.jsonl", signins)

    security: list[dict] = []
    base = DAY + timedelta(days=3, hours=14)
    for index in range(6):
        security.append(_ticket(base + timedelta(seconds=5 * index), "roaster", f"svc_app{index}", "0x17"))
        security.append(_ticket(base + timedelta(seconds=5 * index), "aesuser", f"svc_db{index}", "0x12"))
        security.append(_ticket(base + timedelta(seconds=5 * index), "machineuser", f"WS-{index:02d}$", "0x17"))
    for index in range(25):
        security.append(
            {
                "TimeGenerated": _iso(DAY + timedelta(days=4, hours=4, seconds=6 * index)),
                "EventID": 4625,
                "Computer": "JUMP01",
                "TargetUserName": "EXAMPLE\\admin",
                "IpAddress": "203.0.113.50",
                "LogonType": 3,
            }
        )
    _write(logs / "SecurityEvent.jsonl", security)

    _write(
        logs / "AzureActivity.jsonl",
        [
            {
                "TimeGenerated": _iso(DAY + timedelta(days=4, hours=18)),
                "OperationName": "Create role assignment",
                "OperationNameValue": "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
                "ActivityStatusValue": "Success",
                "Caller": "adm@example.test",
                "CallerIpAddress": "203.0.113.60",
                "_ResourceId": "/subscriptions/example/providers/Microsoft.Authorization/roleAssignments/abc",
            }
        ],
    )

    graph: list[dict] = []
    wide = ["/users", "/groups", "/devices", "/servicePrincipals"]
    narrow = ["/users", "/groups", "/devices"]
    for index in range(120):
        when = DAY + timedelta(days=5, hours=15, seconds=3 * index)
        graph.append(_graph(when, wide[index % 4], "oid-wide", "203.0.113.70"))
        graph.append(_graph(when, narrow[index % 3], "oid-narrow", "203.0.113.71"))
    _write(logs / "MicrosoftGraphActivityLogs.jsonl", graph)

    when = DAY + timedelta(days=5, hours=22)
    _write(
        logs / "DeviceProcessEvents.jsonl",
        [
            _process(when, "web01.example.test", "cmd.exe", "cmd.exe /c whoami", "w3wp.exe"),
            _process(
                when,
                "ws-01.example.test",
                "dbg.exe",
                "C:\\ProgramData\\dbg.exe -accepteula -r -ma 688 o.bin",
                "cmd.exe",
            ),
            _process(
                when,
                "ws-02.example.test",
                "rundll32.exe",
                "rundll32.exe C:\\x\\c.dll, MiniDump 712 o.tmp full",
                "cmd.exe",
            ),
            _process(when, "ws-03.example.test", "notepad.exe", "notepad.exe C:\\notes.txt", "explorer.exe"),
        ],
    )

    _write(
        logs / "AGWAccessLogs.jsonl",
        [
            {
                "TimeGenerated": _iso(DAY + timedelta(days=6, hours=1)),
                "ClientIp": "203.0.113.80",
                "RequestUri": "/files/../../web.config",
                "HttpMethod": "GET",
                "HttpStatus": 404,
            },
            {
                "TimeGenerated": _iso(DAY + timedelta(days=6, hours=2)),
                "ClientIp": "203.0.113.81",
                "RequestUri": "/files/../../web.config",
                "HttpMethod": "GET",
                "HttpStatus": 200,
            },
            # Probing that is turned away, then a request that gets through.
            {
                "TimeGenerated": _iso(DAY + timedelta(days=6, hours=3)),
                "ClientIp": "203.0.113.82",
                "RequestUri": "/files/..%2f..%2fweb.config",
                "HttpMethod": "GET",
                "HttpStatus": 403,
            },
            {
                "TimeGenerated": _iso(DAY + timedelta(days=6, hours=4)),
                "ClientIp": "203.0.113.82",
                "RequestUri": "/files/../../web.config",
                "HttpMethod": "GET",
                "HttpStatus": 200,
            },
        ],
    )

    def script_block(when: datetime, host: str, text: str) -> dict:
        return {
            "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "event": {"dataset": "windows.powershell_operational", "code": "4104", "kind": "event"},
            "host": {"name": host},
            "user": {"name": "SYSTEM"},
            "winlog": {"event_id": "4104", "channel": "Microsoft-Windows-PowerShell/Operational"},
            "powershell": {"file": {"script_block_text": text}},
            "process": {"command_line": text},
        }

    _write(
        logs / "logs-windows.powershell_operational-default.ndjson",
        [
            script_block(
                DAY + timedelta(days=6, hours=3),
                "agent01",
                "$b = [Convert]::FromBase64String($cfg); [IO.File]::WriteAllBytes('C:\\agent\\c.bin', $b)",
            ),
            script_block(
                DAY + timedelta(days=6, hours=4),
                "victim01",
                "IEX ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)))",
            ),
        ],
    )

    store = CaseStore(logs.parent / "case.duckdb")
    ingest_paths(store, [logs])
    report, alerts = run_detections(store, packaged_rules_dir())
    store.close()
    assert report.rule_errors == []
    assert report.truncated_rules == []
    return alerts


def test_spray_bursts_from_one_address_are_reported_separately(detected: list[StoredAlert]) -> None:
    bursts = [alert for alert in _by(detected, "TW-SPRAY-002") if "203.0.113.10" in _values(alert, "ip")]
    assert len(bursts) == 2
    assert {alert.event_time.date() for alert in bursts if alert.event_time} == {
        (DAY + timedelta(days=0)).date(),
        (DAY + timedelta(days=2)).date(),
    }


def test_mfa_interrupts_are_not_counted_as_failures(detected: list[StoredAlert]) -> None:
    for analytic in ("TW-SPRAY-002", "TW-SPRAY-003", "TW-SPRAY-004"):
        assert not [alert for alert in _by(detected, analytic) if "192.0.2.10" in _values(alert, "ip")]


def test_slow_spray_needs_an_address_with_no_success(detected: list[StoredAlert]) -> None:
    slow = _by(detected, "TW-SPRAY-004")
    assert any("203.0.113.30" in _values(alert, "ip") for alert in slow)
    assert not any("203.0.113.31" in _values(alert, "ip") for alert in slow)


def test_mfa_fatigue_threshold(detected: list[StoredAlert]) -> None:
    users = {value for alert in _by(detected, "TW-MFA-001") for value in _values(alert, "user")}
    assert "fatigued@example.test" in users
    assert "short@example.test" not in users


def test_kerberoast_counts_rc4_user_services_only(detected: list[StoredAlert]) -> None:
    users = {value for alert in _by(detected, "TW-KERB-001") for value in _values(alert, "user")}
    assert users == {"roaster"}


def test_windows_failed_logons_feed_spray_analytics(detected: list[StoredAlert]) -> None:
    hits = [
        alert
        for alert in detected
        if alert.analytic_id in {"TW-SPRAY-002", "TW-SPRAY-003"} and "203.0.113.50" in _values(alert, "ip")
    ]
    assert hits


def test_rbac_rule_matches_operation_value(detected: list[StoredAlert]) -> None:
    rbac = [alert for alert in detected if "203.0.113.60" in _values(alert, "ip")]
    assert any(alert.analytic_id.startswith("sigma:") for alert in rbac)


def test_graph_enumeration_needs_four_object_types(detected: list[StoredAlert]) -> None:
    hits = _by(detected, "TW-GRAPH-002")
    assert any("203.0.113.70" in _values(alert, "ip") for alert in hits)
    assert not any("203.0.113.71" in _values(alert, "ip") for alert in hits)


def test_host_behavior_rules(detected: list[StoredAlert]) -> None:
    assert _by(detected, "sigma:tw-webshell-child")
    dump_hosts = {
        value.lower() for alert in _by(detected, "sigma:tw-dump-behavior") for value in _values(alert, "host")
    }
    assert any(host.startswith("ws-01") for host in dump_hosts)
    assert any(host.startswith("ws-02") for host in dump_hosts)
    assert not any(host.startswith("ws-03") for host in dump_hosts)


def test_rejected_web_probe_is_context_and_accepted_probe_is_high(detected: list[StoredAlert]) -> None:
    # A rejected probe used to raise a low alert of its own. Internet scanners send them to
    # every public site, so it now only feeds the correlation of probing that got through.
    assert not _by(detected, "sigma:tw-suspicious-web-rejected")
    assert not _by(detected, "sigma:tw-suspicious-web-accepted-after-probe")
    accepted = _by(detected, "sigma:tw-suspicious-web")
    assert {ip for alert in accepted for ip in _values(alert, "ip")} == {"203.0.113.81", "203.0.113.82"}
    assert all(alert.severity == "high" for alert in accepted)
    through = _by(detected, "sigma:tw-corr-web-probe-then-accepted")
    assert {ip for alert in through for ip in _values(alert, "ip")} == {"203.0.113.82"}
    assert all(alert.severity == "high" for alert in through)


def test_encoded_powershell_needs_execution(detected: list[StoredAlert]) -> None:
    hosts = {
        value.lower() for alert in _by(detected, "sigma:tw-powershell-encoded") for value in _values(alert, "host")
    }
    assert any(host.startswith("victim01") for host in hosts)
    assert not any(host.startswith("agent01") for host in hosts)


def test_windows_security_normalization() -> None:
    path = Path("SecurityEvent.jsonl")
    failed = normalize(
        {
            "TimeGenerated": "2026-12-07T04:00:00Z",
            "EventID": 4625,
            "Computer": "JUMP01",
            "TargetUserName": "EXAMPLE\\admin",
            "IpAddress": "203.0.113.50",
        },
        path,
        1,
    )
    assert failed is not None
    assert (failed.event_category, failed.event_outcome, failed.user_name, failed.source_ip) == (
        "authentication",
        "failure",
        "admin",
        "203.0.113.50",
    )
    ticket = normalize(_ticket(datetime(2026, 12, 7, 5), "roaster", "svc_app1", "0x17"), path, 2)
    assert ticket is not None
    assert (ticket.user_name, ticket.service_name, ticket.event_outcome) == ("roaster", "svc_app1", "success")
    assert json.loads(ticket.extra or "{}").get("TicketEncryptionType") == "0x17"
    issued = normalize(
        {
            "TimeGenerated": "2026-12-07T06:00:00Z",
            "EventID": 4887,
            "Computer": "CA01",
            "EventData": '<EventData><Data Name="Requester">EXAMPLE\\low.user</Data>'
            '<Data Name="Attributes">CertificateTemplate:Legacy SAN:upn=administrator@example.test</Data></EventData>',
        },
        path,
        3,
    )
    assert issued is not None
    assert (issued.user_name, issued.target_user_name) == ("low.user", "administrator")
    machine = normalize(
        {
            "TimeGenerated": "2026-12-07T06:00:00Z",
            "EventID": 4887,
            "Computer": "CA01",
            "EventData": '<EventData><Data Name="Requester">EXAMPLE\\WS-01$</Data>'
            '<Data Name="Attributes">CertificateTemplate:Machine</Data></EventData>',
        },
        path,
        4,
    )
    assert machine is not None
    assert machine.target_user_name is None


def test_entra_result_code_is_not_read_as_windows_event() -> None:
    # A sign-in whose result code equals a Windows logon id must not be rewritten as a Windows logon.
    record = _signin(datetime(2026, 12, 7, 7), "ada@example.test", "198.51.100.7", "4625")
    record["TargetUserName"] = "someone.else"
    event = normalize(record, Path("SigninLogs.jsonl"), 1)
    assert event is not None
    assert event.user_name == "ada@example.test"


def _make(day: int, ip: str, *, user: str = "adm@example.test", severity: str = "critical") -> StoredAlert:
    start = DAY + timedelta(days=day, hours=10)
    return _alert(
        analytic_id="sigma:test-role",
        title="Role assigned",
        severity=severity,
        start=start,
        end=start,
        description="Role assigned",
        tactics=["privilege-escalation"],
        techniques=["T1098.003"],
        entities=[Entity("user", user), Entity("ip", ip)],
        evidence_count=1,
        evidence_ids=[f"e{day}{ip}"],
        source="sigma",
        entity_key=f"{user}|{ip}|{day}",
    )


def test_recurring_alerts_fold_but_a_new_public_address_stays() -> None:
    routine = [_make(day, "192.0.2.10") for day in range(4)]
    stolen = _make(5, "203.0.113.90")
    out = collapse_recurring([*routine, stolen])
    folded = [alert for alert in out if alert.title.startswith("Recurring:")]
    assert len(folded) == 1 and folded[0].severity == "low"
    assert folded[0].evidence_count == 4
    assert stolen in out and stolen.severity == "critical"


def test_internal_addresses_do_not_break_the_fold() -> None:
    pods = [_make(day, f"10.240.0.{day + 1}", user="system:serviceaccount:kube-system:ctrl") for day in range(4)]
    out = collapse_recurring(pods)
    assert len(out) == 1 and out[0].title.startswith("Recurring:")


def test_one_alert_running_for_days_folds_like_daily_repeats() -> None:
    # An application that polls a vault without a 30 minute gap yields one session that
    # spans the whole case. That is routine, just like one alert a day.
    poller = _make(0, "192.0.2.53", user="", severity="high")
    assert poller.event_time is not None
    poller = replace(
        poller,
        entities=[Entity("ip", "192.0.2.53")],
        end_time=poller.event_time + timedelta(days=6),
        evidence_count=4000,
    )
    out = collapse_recurring([poller])
    assert len(out) == 1 and out[0].title.startswith("Recurring:") and out[0].severity == "low"
    assert "on 7 days" in out[0].description
    # A burst that crosses midnight covers two days and is kept.
    burst = replace(poller, end_time=poller.event_time + timedelta(hours=15))
    assert collapse_recurring([burst]) == [burst]
    # An alert that links two events days apart is not continuous activity and is kept.
    linked = replace(poller, evidence_count=2)
    assert collapse_recurring([linked]) == [linked]


def _reads(analytic: str, ip: str, hour: int, *, severity: str = "high", user: str = "") -> StoredAlert:
    start = DAY + timedelta(hours=hour)
    entities = [Entity("ip", ip)] + ([Entity("user", user)] if user else [])
    return _alert(
        analytic_id=analytic,
        title=analytic,
        severity=severity,
        start=start,
        end=start + timedelta(minutes=20),
        description=analytic,
        tactics=["credential-access"],
        techniques=["T1552"],
        entities=entities,
        evidence_count=9,
        evidence_ids=[],
        source="native",
        entity_key=f"{analytic}|{ip}|{hour}",
    )


def test_credential_burst_covered_by_a_specific_secret_alert_is_dropped() -> None:
    vault = _reads("TW-VAULT-001", "203.0.113.25", 3)
    burst = _reads("TW-CRED-001", "203.0.113.25", 3)
    assert _drop_covered_credential_bursts([vault, burst]) == [vault]
    pod = "system:serviceaccount:portal:report-renderer"
    secret = _reads("sigma:tw-k8s-secret", "10.240.0.77", 3, user=pod)
    by_user = _reads("TW-CRED-001", "10.240.0.78", 3, user=pod.upper())
    assert _drop_covered_credential_bursts([secret, by_user]) == [secret]


def test_credential_burst_elsewhere_or_more_severe_stands() -> None:
    vault = _reads("TW-VAULT-001", "203.0.113.25", 3)
    other_address = _reads("TW-CRED-001", "203.0.113.26", 3)
    later = _reads("TW-CRED-001", "203.0.113.25", 6)
    kept = [vault, other_address, later]
    assert _drop_covered_credential_bursts(kept) == kept
    quiet = _reads("TW-VAULT-001", "203.0.113.25", 3, severity="low")
    loud = _reads("TW-CRED-001", "203.0.113.25", 3)
    assert _drop_covered_credential_bursts([quiet, loud]) == [quiet, loud]


def test_two_days_are_not_folded() -> None:
    pair = [_make(day, "192.0.2.10") for day in range(2)]
    assert collapse_recurring(pair) == pair


def test_truncated_sigma_rule_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "any_read.yml").write_text(
        """
title: Any read
id: any-read
detection:
  selection:
    event.action: read
  condition: selection
level: low
""",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    store.con.executemany(
        "INSERT INTO events (event_id, content_hash, event_time, user_name, event_action) VALUES (?, ?, ?, ?, ?)",
        [(f"r{index}", f"h{index}", f"2026-12-07 0{index}:00:00", f"user{index}", "read") for index in range(3)],
    )
    monkeypatch.setattr(detect_run, "SIGMA_ROW_LIMIT", 2)
    report, _alerts = run_detections(store, rules)
    store.close()
    assert report.truncated_rules == [str(rules / "any_read.yml")]
