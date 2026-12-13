"""Ingest in worker processes stores the same rows and reports as ingest in-process.

Every value is invented.
"""

from __future__ import annotations

import json
from concurrent.futures import BrokenExecutor, Executor, Future
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tracewright.cli import main as cli_main
from tracewright.ingest import run as ingest_run
from tracewright.ingest.run import default_workers, ingest_paths
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 9, 0, 0)


def _signin(index: int) -> str:
    return json.dumps(
        {
            "TimeGenerated": (DAY + timedelta(seconds=index)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "OperationName": "Sign-in activity",
            "Category": "SignInLogs",
            "ResultType": "0" if index % 3 else "50126",
            "UserPrincipalName": f"user{index % 7}@example.test",
            "IPAddress": f"203.0.113.{index % 50}",
            "AppDisplayName": "Office 365",
        }
    )


@pytest.fixture()
def logs(tmp_path: Path) -> Path:
    root = tmp_path / "logs" / "sentinel"
    root.mkdir(parents=True)
    lines: list[str] = []
    for index in range(4500):
        lines.append(_signin(index))
        if index % 997 == 0:
            lines.append("{not json")
        if index % 1499 == 0:
            lines.append('"a string, not an object"')
        if index % 1201 == 0:
            lines.append(_signin(index))  # the same record again on the next line
    (root / "SigninLogs.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (root / "AuditLogs.jsonl").write_text("{}\n" + _signin(9000) + "\n", encoding="utf-8")
    return tmp_path / "logs"


def _load(path: Path, logs: Path, workers: int) -> tuple[list[tuple[Any, ...]], dict[str, Any]]:
    store = CaseStore(path)
    try:
        report = ingest_paths(store, [logs], workers=workers)
        columns = [row[0] for row in store.execute("DESCRIBE events").fetchall() if row[0] != "ingested_at"]
        rows = store.execute(f"SELECT {', '.join(columns)} FROM events ORDER BY event_id").fetchall()
    finally:
        store.close()
    return rows, json.loads(report.to_json())


def test_workers_store_the_same_rows_and_report(logs: Path, tmp_path: Path) -> None:
    serial_rows, serial_report = _load(tmp_path / "serial.duckdb", logs, 0)
    parallel_rows, parallel_report = _load(tmp_path / "parallel.duckdb", logs, 2)
    assert serial_rows == parallel_rows
    assert serial_report == parallel_report
    assert serial_report["malformed"] > 0 and serial_report["errors"]
    assert serial_report["stored"] == 4505


def test_default_workers_stay_in_process_for_small_inputs() -> None:
    assert default_workers(0) == 0
    assert default_workers(1024 * 1024) == 0
    assert 0 <= default_workers(10 * 1024**3) <= 8


@pytest.mark.parametrize("workers", [-1, 65])
def test_out_of_range_workers_are_refused(logs: Path, tmp_path: Path, workers: int) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    try:
        with pytest.raises(ValueError):
            ingest_paths(store, [logs], workers=workers)
        assert store.execute("SELECT count(*) FROM events").fetchone() == (0,)
    finally:
        store.close()


@pytest.mark.parametrize("value", ["-1", "65", "two"])
def test_cli_refuses_bad_workers(tmp_path: Path, logs: Path, value: str) -> None:
    with pytest.raises(SystemExit):
        cli_main(["ingest", "--case-dir", str(tmp_path), "--case", "c", "--input", str(logs), "--workers", value])
    assert not (tmp_path / "c").exists()


class _BrokenPool(Executor):
    """A pool whose workers have all died."""

    def __init__(self) -> None:
        self.shut = False

    def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Future[Any]:
        future: Future[Any] = Future()
        future.set_exception(BrokenExecutor("worker died"))
        return future

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        self.shut = True


def test_a_broken_pool_fails_one_file_and_the_rest_load_in_process(
    logs: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pools: list[_BrokenPool] = []

    def make(workers: int) -> Executor:
        pools.append(_BrokenPool())
        return pools[-1]

    monkeypatch.setattr(ingest_run, "_make_pool", make)
    store = CaseStore(tmp_path / "case.duckdb")
    try:
        report = ingest_paths(store, [logs], workers=2)
    finally:
        store.close()
    assert len(pools) == 1 and pools[0].shut
    assert report.files_failed == 1
    assert report.files_ingested == 1
    assert any(error["error"] == "BrokenExecutor" for error in report.errors)
