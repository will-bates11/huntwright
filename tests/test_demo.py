"""The demo case: invented logs that raise the intended alerts and nothing on routine work."""

from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from huntwright.cli import _shell_quote, main
from huntwright.demo import run_demo, write_demo_logs
from huntwright.store import CaseStore

EXPECTED = {
    "HW-SPRAY-002",
    "HW-GUESS-001",
    "sigma:hw-entra-privileged-role",
    "HW-PS-001",
    "sigma:hw-lsass-access",
    "HW-CADENCE-001",
    "HW-AGENT-001",
    "HW-CHAIN-001",
    "HW-STAGE-001",
}
# Addresses of the routine activity: the office, Ada's home, and the deploy runners.
ROUTINE_IPS = {"192.0.2.30", "198.51.100.10", "192.0.2.40", "192.0.2.41", "192.0.2.42", "192.0.2.43"}
DOCUMENTATION_NETS = [ipaddress.ip_network(net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def test_demo_raises_the_intended_alerts(tmp_path: Path) -> None:
    result = run_demo(tmp_path)
    assert result.detect.rule_errors == []
    assert result.ingest.files_failed == 0
    assert result.ingest.malformed == 0
    assert {alert.analytic_id for alert in result.alerts} == EXPECTED
    named = {entity.value for alert in result.alerts for entity in alert.entities}
    assert not named & ROUTINE_IPS
    assert "ci-old" in named
    assert "203.0.113.50" in named


def test_demo_uses_only_documentation_addresses(tmp_path: Path) -> None:
    result = run_demo(tmp_path)
    with CaseStore(result.case_path) as store:
        rows = store.con.execute(
            "SELECT DISTINCT source_ip FROM events WHERE source_ip IS NOT NULL AND source_ip <> ''"
        ).fetchall()
        domains = store.con.execute(
            "SELECT DISTINCT split_part(user_name, '@', 2) FROM events WHERE user_name LIKE '%@%'"
        ).fetchall()
    assert rows
    for (value,) in rows:
        address = ipaddress.ip_address(value)
        assert any(address in net for net in DOCUMENTATION_NETS), value
    assert {domain for (domain,) in domains} == {"example.com"}


def test_demo_logs_are_the_same_every_time(tmp_path: Path) -> None:
    first = write_demo_logs(tmp_path / "a")
    second = write_demo_logs(tmp_path / "b")
    assert [path.relative_to(tmp_path / "a") for path in first] == [path.relative_to(tmp_path / "b") for path in second]
    for left, right in zip(first, second, strict=True):
        assert left.read_bytes() == right.read_bytes()


def test_demo_logs_refuse_an_existing_folder(tmp_path: Path) -> None:
    (tmp_path / "logs").mkdir()
    with pytest.raises(FileExistsError):
        write_demo_logs(tmp_path / "logs")


def test_demo_refuses_an_existing_case(tmp_path: Path) -> None:
    run_demo(tmp_path)
    case = tmp_path / "demo" / "case.duckdb"
    before = case.stat().st_mtime_ns
    with pytest.raises(ValueError, match="already exists"):
        run_demo(tmp_path)
    assert case.stat().st_mtime_ns == before


def test_demo_refuses_leftover_logs(tmp_path: Path) -> None:
    (tmp_path / "demo" / "demo-logs").mkdir(parents=True)
    with pytest.raises(ValueError, match="already exists"):
        run_demo(tmp_path)
    assert not (tmp_path / "demo" / "case.duckdb").exists()


def test_demo_refuses_a_bad_case_name(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="case name"):
        run_demo(tmp_path, "../outside")
    assert not (tmp_path.parent / "outside").exists()


def test_next_commands_are_quoted_for_the_platform_shell() -> None:
    assert _shell_quote("/tmp/my cases", windows=False) == "'/tmp/my cases'"
    assert _shell_quote("/tmp/cases", windows=False) == "/tmp/cases"
    # cmd.exe does not read single quotes, and a backslash alone needs no quoting there.
    assert _shell_quote(r"C:\Users\alex\cases", windows=True) == r"C:\Users\alex\cases"
    assert _shell_quote(r"C:\My Cases", windows=True) == r'"C:\My Cases"'


def test_demo_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--case-dir", str(tmp_path), "demo", "--case", "try-1"]) == 0
    out = capsys.readouterr().out
    assert "Raised 11 alerts" in out
    assert "Password spray against many accounts" in out
    assert f"huntwright report --case try-1 --case-dir {tmp_path}" in out
    assert main(["--case-dir", str(tmp_path), "demo", "--case", "try-1"]) == 1
    assert "already exists" in capsys.readouterr().err
    assert main(["--case-dir", str(tmp_path), "report", "--case", "try-1", "--output", str(tmp_path / "r.md")]) == 0
