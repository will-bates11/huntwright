"""HW-GUESS-001: failed sign-ins from one address that end in a successful one."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from huntwright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from huntwright.ingest.run import ingest_paths
from huntwright.store import CaseStore
from huntwright.tuning import load_tuning

T0 = datetime(2026, 12, 7, 9, 0, 0)
WRONG_PASSWORD = "50126"
MFA_REQUIRED = "50074"


def _signin(when: datetime, upn: str, ip: str, code: str = WRONG_PASSWORD) -> dict:
    return {
        "TimeGenerated": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "Type": "SigninLogs",
        "ResultType": code,
        "UserPrincipalName": upn,
        "IPAddress": ip,
        "AppDisplayName": "Office 365",
        "CorrelationId": f"{upn}-{ip}-{when.timestamp()}",
    }


def _run(tmp_path: Path, rows: list[dict], tuning: str | None = None) -> list[StoredAlert]:
    logs = tmp_path / "SigninLogs.jsonl"
    logs.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    loaded = None
    if tuning is not None:
        tuning_file = tmp_path / "tuning.yml"
        tuning_file.write_text(tuning, encoding="utf-8")
        loaded = load_tuning(tuning_file)
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs])
        _report, alerts = run_detections(store, packaged_rules_dir(), loaded)
    return [alert for alert in alerts if alert.analytic_id == "HW-GUESS-001"]


def _entities(alert: StoredAlert) -> set[tuple[str, str]]:
    return {(entity.type, entity.value) for entity in alert.entities}


def _stuffing(ip: str, accounts: int, start: datetime = T0) -> list[dict]:
    """Failures for several accounts three seconds apart."""
    return [_signin(start + timedelta(seconds=3 * index), f"user{index}@corp.example", ip) for index in range(accounts)]


def test_many_accounts_fail_then_one_signs_in(tmp_path: Path) -> None:
    rows = _stuffing("203.0.113.9", 6)
    # A password that is right works on the first try, so the account need not have failed.
    rows.append(_signin(T0 + timedelta(seconds=40), "lucky@corp.example", "203.0.113.9", "0"))
    (alert,) = _run(tmp_path, rows)
    assert alert.severity == "high"
    assert _entities(alert) >= {("user", "lucky@corp.example"), ("ip", "203.0.113.9")}
    assert "6 accounts" in alert.description
    assert alert.techniques == ["T1110.003", "T1078"]


def test_one_account_fails_repeatedly_then_signs_in(tmp_path: Path) -> None:
    rows = [_signin(T0 + timedelta(seconds=3 * index), "carol@corp.example", "203.0.113.9") for index in range(5)]
    rows.append(_signin(T0 + timedelta(seconds=20), "carol@corp.example", "203.0.113.9", "0"))
    (alert,) = _run(tmp_path, rows)
    assert alert.severity == "medium"
    assert _entities(alert) >= {("user", "carol@corp.example"), ("ip", "203.0.113.9")}
    assert alert.techniques == ["T1110.001", "T1078"]


@pytest.mark.parametrize(
    "name",
    [
        "a few typos",
        "failures only",
        "success first",
        "success elsewhere",
        "mfa prompts",
        "old failures",
        "shared office address",
        "later episode",
    ],
)
def test_ordinary_sign_ins_raise_nothing(tmp_path: Path, name: str) -> None:
    ip = "203.0.113.9"
    carol = "carol@corp.example"
    ok_at = T0 + timedelta(seconds=60)
    rows: list[dict]
    if name == "a few typos":
        rows = [_signin(T0 + timedelta(seconds=5 * index), carol, ip) for index in range(4)]
        rows.append(_signin(ok_at, carol, ip, "0"))
    elif name == "failures only":
        rows = _stuffing(ip, 8)
    elif name == "success first":
        rows = [_signin(T0 - timedelta(seconds=30), carol, ip, "0"), *_stuffing(ip, 8)]
    elif name == "success elsewhere":
        rows = [*_stuffing(ip, 8), _signin(ok_at, "user0@corp.example", "198.51.100.44", "0")]
    elif name == "mfa prompts":
        rows = [_signin(T0 + timedelta(seconds=5 * index), carol, ip, MFA_REQUIRED) for index in range(8)]
        rows.append(_signin(ok_at, carol, ip, "0"))
    elif name == "old failures":
        # Six failures, but spread over an hour: only one falls in the 10 minutes before.
        rows = [_signin(T0 + timedelta(minutes=12 * index), carol, ip) for index in range(6)]
        rows.append(_signin(T0 + timedelta(minutes=61), carol, ip, "0"))
    elif name == "shared office address":
        # Six people never get in, but the address signs in more accounts than an attacker's would.
        rows = _stuffing(ip, 6)
        rows += [_signin(ok_at + timedelta(seconds=index), f"staff{index}@corp.example", ip, "0") for index in range(3)]
    else:
        # The failures and the sign-in are separate episodes, more than 15 minutes apart.
        rows = [*_stuffing(ip, 8), _signin(T0 + timedelta(minutes=40), carol, ip, "0")]
    assert _run(tmp_path, rows) == []


def test_threshold_is_set_in_the_tuning_file(tmp_path: Path) -> None:
    rows = [_signin(T0 + timedelta(seconds=5 * index), "carol@corp.example", "203.0.113.9") for index in range(3)]
    rows.append(_signin(T0 + timedelta(seconds=30), "carol@corp.example", "203.0.113.9", "0"))
    (tmp_path / "default").mkdir()
    (tmp_path / "tuned").mkdir()
    assert _run(tmp_path / "default", rows) == []
    assert len(_run(tmp_path / "tuned", rows, "thresholds:\n  HW-GUESS-001: 3\n")) == 1


def test_each_address_and_episode_is_its_own_alert(tmp_path: Path) -> None:
    later = T0 + timedelta(hours=3)
    rows = [
        *_stuffing("203.0.113.9", 6),
        _signin(T0 + timedelta(seconds=40), "user2@corp.example", "203.0.113.9", "0"),
        *_stuffing("203.0.113.9", 6, later),
        _signin(later + timedelta(seconds=40), "user4@corp.example", "203.0.113.9", "0"),
        *_stuffing("198.51.100.7", 6),
    ]
    alerts = _run(tmp_path, rows)
    assert sorted(alert.event_time.replace(tzinfo=None) for alert in alerts if alert.event_time) == [T0, later]
    assert all(("ip", "203.0.113.9") in _entities(alert) for alert in alerts)
    # The account that got in had failed first, so it is not counted among those that never did.
    assert all("5 accounts" in alert.description for alert in alerts)
