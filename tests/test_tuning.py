"""Tuning files: strict loading, allow lists, severity and threshold changes, and reporting."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

import pytest

from tracewright.cli import main as cli_main
from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.identity import IdentityResolver
from tracewright.ingest.run import ingest_paths
from tracewright.models import Entity
from tracewright.report import build_report, render_markdown
from tracewright.store import CaseStore
from tracewright.tuning import TuningError, apply_tuning, load_tuning, parse_tuning

TODAY = date(2026, 12, 13)
T0 = datetime(2026, 12, 7, 9, 0, 0)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ([], "must be a mapping"),
        ({"suppres": []}, "unknown tuning keys: suppres"),
        ({"version": 2}, "version must be 1"),
        ({"suppress": [{"analytic": "TW-CRED-001", "user": "svc"}]}, "reason must be a non-empty string"),
        ({"suppress": [{"analytic": "TW-CRED-001", "reason": "x"}]}, "needs a user, ip or host"),
        ({"suppress": [{"analytic": "TW-CRED-001", "user": "*", "reason": "x"}]}, "matches every value"),
        ({"suppress": [{"analytic": "TW-CRED-001", "host": "?*", "reason": "x"}]}, "matches every value"),
        ({"suppress": [{"analytic": "TW-CRED-001", "ip": "0.0.0.0/0", "reason": "x"}]}, "wider than /8"),
        ({"suppress": [{"analytic": "TW-CRED-001", "ip": "2001::/8", "reason": "x"}]}, "wider than /16"),
        ({"suppress": [{"analytic": "TW-CRED-001", "ip": "10.0.0.300", "reason": "x"}]}, "not an address"),
        ({"suppress": [{"analytic": "cred", "user": "svc", "reason": "x"}]}, "must be a native id"),
        ({"suppress": [{"analytic": "TW-CRED-001", "user": "svc", "reason": "x", "until": 1}]}, "unknown keys"),
        (
            {"suppress": [{"analytic": "TW-CRED-001", "user": "svc", "reason": "x", "expires": "soon"}]},
            "expires must be a date",
        ),
        (
            {"suppress": [{"analytic": "TW-CRED-001", "user": "svc", "reason": "x", "expires": datetime(2027, 1, 1)}]},
            "expires must be a date",
        ),
        ({"suppress": [{"analytic": "TW-CRED-001", "user": "svc", "reason": "line\nbreak"}]}, "one line"),
        ({"severity": {"TW-CRED-001": "urgent"}}, "must be one of"),
        ({"thresholds": {"TW-GRAPH-001": 5}}, "thresholds key"),
        ({"thresholds": {"TW-CRED-001": 0}}, "whole number"),
        ({"thresholds": {"TW-CRED-001": True}}, "whole number"),
        ({"thresholds": {"TW-CRED-001": "9"}}, "whole number"),
        ({"domains": ["not a domain"]}, "not a domain name"),
        ({"identities": [{"user": "alex@contoso.com"}]}, "at least one other name"),
        (
            {"identities": [{"user": "a@contoso.com", "also": ["x"]}, {"user": "b@contoso.com", "also": ["x"]}]},
            "already an alias",
        ),
        (
            {
                "identities": [
                    {"user": "a@contoso.com", "also": ["b@contoso.com"]},
                    {"user": "b@contoso.com", "also": ["c"]},
                ]
            },
            "both an alias and a user",
        ),
    ],
)
def test_bad_tuning_is_refused(data: object, message: str) -> None:
    with pytest.raises(TuningError, match=message):
        parse_tuning(data)


def test_empty_file_tunes_nothing(tmp_path: Path) -> None:
    path = tmp_path / "tuning.yml"
    path.write_text("# nothing yet\n", encoding="utf-8")
    tuning = load_tuning(path)
    assert tuning.suppressions == ()
    assert tuning.threshold("TW-CRED-001") == 8


def test_load_refuses_large_and_unparseable_files(tmp_path: Path) -> None:
    big = tmp_path / "big.yml"
    big.write_bytes(b"#" * (1024 * 1024 + 1))
    with pytest.raises(TuningError, match="larger than"):
        load_tuning(big)
    broken = tmp_path / "broken.yml"
    broken.write_text("suppress: [\n", encoding="utf-8")
    with pytest.raises(TuningError, match="not valid YAML"):
        load_tuning(broken)
    unsafe = tmp_path / "unsafe.yml"
    unsafe.write_text("suppress: !!python/object/apply:os.system ['true']\n", encoding="utf-8")
    with pytest.raises(TuningError, match="not valid YAML"):
        load_tuning(unsafe)
    with pytest.raises(TuningError, match="cannot read"):
        load_tuning(tmp_path / "missing.yml")


@dataclass
class _Alert:
    analytic_id: str
    severity: str
    entities: list[Entity]


def _alerts() -> list[_Alert]:
    return [
        _Alert("TW-CRED-001", "high", [Entity("user", "CONTOSO\\svc-backup"), Entity("ip", "10.20.0.5")]),
        _Alert("TW-CRED-001", "high", [Entity("user", "alex@contoso.com"), Entity("ip", "203.0.113.9")]),
        _Alert("sigma:tw-suspicious-web-rejected", "low", [Entity("ip", "198.51.100.7")]),
        _Alert("TW-PS-001", "high", [Entity("host", "build01.contoso.local"), Entity("user", "builder")]),
        _Alert("TW-PS-001", "high", [Entity("host", "ws07.contoso.local"), Entity("user", "builder")]),
    ]


def test_allow_list_entries_match_only_what_they_name() -> None:
    tuning = parse_tuning(
        {
            "suppress": [
                {"analytic": "TW-CRED-001", "user": "svc-*@contoso.com", "reason": "backup agent"},
                {"analytic": "TW-PS-001", "host": "build01", "user": "builder", "reason": "build scripts"},
                {"analytic": "TW-SPRAY-001", "ip": "198.51.100.0/24", "reason": "never matches"},
            ],
            "severity": {"sigma:tw-suspicious-web-rejected": "info"},
        }
    )
    resolver = IdentityResolver(domains=["contoso.com"])
    kept, report = apply_tuning(_alerts(), tuning, resolver, TODAY)
    assert [(alert.analytic_id, alert.entities[0].value) for alert in kept] == [
        ("TW-CRED-001", "alex@contoso.com"),
        ("sigma:tw-suspicious-web-rejected", "198.51.100.7"),
        ("TW-PS-001", "ws07.contoso.local"),
    ]
    assert kept[1].severity == "info"
    assert report.suppressed == 2
    assert report.severity_changed == 1
    assert [entry["suppressed"] for entry in report.by_entry] == [1, 1, 0]


def test_ip_entries_match_ranges_and_mapped_addresses() -> None:
    tuning = parse_tuning({"suppress": [{"analytic": "TW-CRED-001", "ip": "10.20.0.0/16", "reason": "jump hosts"}]})
    alerts = [
        _Alert("TW-CRED-001", "high", [Entity("ip", "::ffff:10.20.4.4")]),
        _Alert("TW-CRED-001", "high", [Entity("ip", "10.21.0.1")]),
        _Alert("TW-CRED-001", "high", [Entity("ip", "not-an-address")]),
        _Alert("TW-CRED-001", "high", [Entity("user", "no address")]),
    ]
    kept, report = apply_tuning(alerts, tuning, IdentityResolver(), TODAY)
    assert report.suppressed == 1
    assert len(kept) == 3


def test_expired_entries_allow_nothing_and_are_reported() -> None:
    tuning = parse_tuning(
        {
            "suppress": [
                {"analytic": "TW-CRED-001", "user": "alex@contoso.com", "reason": "migration", "expires": TODAY},
                {
                    "analytic": "TW-CRED-001",
                    "user": "CONTOSO\\svc-backup",
                    "reason": "old agent",
                    "expires": TODAY - timedelta(days=1),
                },
            ]
        }
    )
    kept, report = apply_tuning(_alerts(), tuning, IdentityResolver(), TODAY)
    assert report.suppressed == 1
    assert report.expired == [{"entry": 2, "analytic": "TW-CRED-001", "expires": "2026-12-12"}]
    assert any(alert.entities[0].value == "CONTOSO\\svc-backup" for alert in kept)


def _failed(when: datetime, upn: str, ip: str) -> dict:
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    return {
        "time": stamp,
        "resourceId": "/tenants/00000000-0000-4000-8000-000000000001/providers/Microsoft.aadiam",
        "operationName": "Sign-in activity",
        "category": "SignInLogs",
        "resultType": "50126",
        "callerIpAddress": ip,
        "properties": {
            "id": f"{ip}-{upn}-{stamp}",
            "createdDateTime": stamp,
            "userPrincipalName": upn,
            "ipAddress": ip,
            "appDisplayName": "Office 365",
            "status": {"errorCode": 50126},
        },
    }


@pytest.fixture
def spray_case(tmp_path: Path) -> Path:
    """Twelve failed sign-ins from one address and twenty-five from another."""
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = [_failed(T0 + timedelta(seconds=20 * n), f"user{n}@contoso.com", "203.0.113.10") for n in range(12)]
    rows += [_failed(T0 + timedelta(seconds=10 * n), f"user{n}@contoso.com", "198.51.100.7") for n in range(25)]
    (logs / "signin.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    cases = tmp_path / "cases"
    assert cli_main(["--case-dir", str(cases), "ingest", "--case", "spray", "--input", str(logs)]) == 0
    return cases


def _spray_sources(cases: Path) -> set[str]:
    with CaseStore(cases / "spray" / "case.duckdb") as store:
        rows = store.execute("SELECT entities FROM alerts WHERE analytic_id = 'TW-SPRAY-002'").fetchall()
    return {entity["value"] for (entities,) in rows for entity in json.loads(entities) if entity["type"] == "ip"}


def test_thresholds_and_allow_lists_change_detection(spray_case: Path, tmp_path: Path) -> None:
    assert cli_main(["--case-dir", str(spray_case), "detect", "--case", "spray"]) == 0
    assert _spray_sources(spray_case) == {"198.51.100.7"}

    tuning = tmp_path / "tuning.yml"
    tuning.write_text(
        "version: 1\n"
        "thresholds:\n"
        "  TW-SPRAY-002: 10\n"
        "suppress:\n"
        "  - analytic: TW-SPRAY-002\n"
        "    ip: 198.51.100.7\n"
        "    reason: Weekly password audit from the security team scanner\n"
        "    expires: 2099-01-01\n",
        encoding="utf-8",
    )
    detect = ["--case-dir", str(spray_case), "detect", "--case", "spray", "--tuning", str(tuning)]
    assert cli_main(detect) == 0
    assert _spray_sources(spray_case) == {"203.0.113.10"}

    with CaseStore(spray_case / "spray" / "case.duckdb") as store:
        report = build_report(store)
    assert report["tuning"]["suppressed"] >= 1
    assert report["tuning"]["thresholds"] == {"TW-SPRAY-002": 10}
    assert report["tuning"]["by_entry"][0]["reason"].startswith("Weekly password audit")
    assert "## Tuning" in render_markdown(report)

    # Running again without the file restores the defaults and drops the tuning record.
    assert cli_main(["--case-dir", str(spray_case), "detect", "--case", "spray"]) == 0
    assert _spray_sources(spray_case) == {"198.51.100.7"}
    with CaseStore(spray_case / "spray" / "case.duckdb") as store:
        assert build_report(store)["tuning"] == {}


def test_bad_tuning_file_leaves_the_case_unchanged(spray_case: Path, tmp_path: Path) -> None:
    assert cli_main(["--case-dir", str(spray_case), "detect", "--case", "spray"]) == 0
    tuning = tmp_path / "tuning.yml"
    tuning.write_text("suppress:\n  - analytic: TW-SPRAY-002\n    ip: 198.51.100.7\n", encoding="utf-8")
    assert cli_main(["--case-dir", str(spray_case), "detect", "--case", "spray", "--tuning", str(tuning)]) == 1
    assert _spray_sources(spray_case) == {"198.51.100.7"}


def test_run_detections_without_tuning_matches_defaults(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = [_failed(T0 + timedelta(seconds=10 * n), f"user{n}@contoso.com", "198.51.100.7") for n in range(25)]
    (logs / "signin.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs])
        report, alerts = run_detections(store, packaged_rules_dir())
    assert report.suppressed == 0
    assert report.tuning is None
    assert any(alert.analytic_id == "TW-SPRAY-002" for alert in alerts)
