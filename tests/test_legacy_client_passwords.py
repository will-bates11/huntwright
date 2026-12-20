"""Legacy sign-in clients that are stopped only after the password is accepted.

Each attack has a look-alike that must stay quiet. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from huntwright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from huntwright.ingest.run import ingest_paths
from huntwright.store import CaseStore
from huntwright.tuning import load_tuning

START = datetime(2026, 12, 7, 3, 0, 0)

TESTER = "198.51.100.11"
LONE = "198.51.100.12"
SLOW = "198.51.100.13"
WRONG = "198.51.100.14"
BROWSER = "198.51.100.15"
OFFICE = "203.0.113.10"
MANY = "198.51.100.16"


def _signin(minute: float, user: str, address: str, client: str, result: str) -> dict:
    return {
        "TimeGenerated": (START + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "ResultType": result,
        "UserPrincipalName": f"{user}@example.test",
        "IPAddress": address,
        "ClientAppUsed": client,
        "AppDisplayName": "Office 365 Exchange Online",
    }


def _rows() -> list[dict]:
    rows = [
        # Three accounts in two minutes: MFA required twice, blocked by Conditional Access once.
        _signin(0, "dana", TESTER, "Other clients", "50074"),
        _signin(0.5, "eli", TESTER, "IMAP4", "50076"),
        _signin(1, "fay", TESTER, "Exchange ActiveSync", "53003"),
        _signin(1.5, "Dana", TESTER, "Other clients", "50074"),
        # One account alone: a phone's old mail profile, on whatever network it is on.
        _signin(10, "gil", LONE, "Exchange ActiveSync", "50074"),
        _signin(11, "gil", LONE, "Exchange ActiveSync", "50074"),
        # Two accounts from one address, but an hour apart.
        _signin(20, "hal", SLOW, "POP3", "50074"),
        _signin(80, "ivy", SLOW, "POP3", "50074"),
        # Wrong passwords through a legacy client prove nothing.
        _signin(30, "jon", WRONG, "IMAP4", "50126"),
        _signin(31, "kim", WRONG, "IMAP4", "50126"),
        _signin(32, "lee", WRONG, "IMAP4", "50053"),
        # Browsers told to do MFA: people who then go on to do it.
        _signin(40, "max", BROWSER, "Browser", "50074"),
        _signin(41, "nia", BROWSER, "Browser", "50076"),
        _signin(42, "oli", BROWSER, "Mobile Apps and Desktop clients", "50074"),
    ]
    # An office where MFA was turned on and old mail clients keep retrying. Its people also
    # sign in from there, hours earlier and later.
    for index, user in enumerate(("pam", "quin", "raj")):
        rows.append(_signin(-300 + index, user, OFFICE, "Browser", "0"))
        rows.append(_signin(50 + index, user, OFFICE, "Authenticated SMTP", "50076"))
    # Seven accounts: the description names five.
    for index in range(7):
        rows.append(_signin(60 + index * 0.2, f"user{index}", MANY, "Other clients", "50074"))
    return rows


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("legacy")
    logs = root / "logs"
    logs.mkdir()
    (logs / "SigninLogs.jsonl").write_text("".join(json.dumps(row) + "\n" for row in _rows()), encoding="utf-8")
    with CaseStore(root / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
    return root


def _detect(case: Path, tuning: Path | None = None) -> dict[str, list[StoredAlert]]:
    with CaseStore(case / "case.duckdb") as store:
        _report, alerts = run_detections(store, packaged_rules_dir(), load_tuning(tuning) if tuning else None)
    found: dict[str, list[StoredAlert]] = {}
    for alert in alerts:
        if alert.analytic_id == "HW-LEGACY-001":
            (address,) = [entity.value for entity in alert.entities if entity.type == "ip"]
            found.setdefault(address, []).append(alert)
    return found


def test_accounts_proved_from_one_address_are_reported(case: Path) -> None:
    found = _detect(case)
    assert set(found) == {TESTER, MANY}
    (alert,) = found[TESTER]
    (many,) = found[MANY]
    assert alert.severity == "medium"
    assert (alert.event_time, alert.end_time) == (START, START + timedelta(minutes=1.5))
    assert alert.evidence_count == 4
    assert "tried 3 accounts" in alert.description
    assert "dana@example.test, eli@example.test, fay@example.test." in alert.description
    assert alert.techniques == ["T1110.003", "T1078"]
    assert "tried 7 accounts" in many.description and "and 2 more." in many.description


@pytest.mark.parametrize("address", [LONE, SLOW, WRONG, BROWSER, OFFICE])
def test_look_alikes_stay_quiet(case: Path, address: str) -> None:
    assert address not in _detect(case)


def test_the_account_count_can_be_tuned(case: Path, tmp_path: Path) -> None:
    tuning = tmp_path / "tuning.yml"
    tuning.write_text("thresholds:\n  HW-LEGACY-001: 1\n", encoding="utf-8")
    # One account is enough now, and the pair an hour apart is two episodes of one each.
    loose = _detect(case, tuning)
    assert set(loose) == {TESTER, MANY, LONE, SLOW}
    assert len(loose[SLOW]) == 2
    tuning.write_text("thresholds:\n  HW-LEGACY-001: 4\n", encoding="utf-8")
    assert set(_detect(case, tuning)) == {MANY}
