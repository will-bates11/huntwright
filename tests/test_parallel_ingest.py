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

from huntwright.cli import main as cli_main
from huntwright.ingest import run as ingest_run
from huntwright.ingest.run import default_workers, ingest_paths
from huntwright.store import CaseStore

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


def test_default_workers_count_cpus_without_affinity(monkeypatch: pytest.MonkeyPatch) -> None:
    # macOS and Windows have no os.sched_getaffinity.
    monkeypatch.delattr(ingest_run.os, "sched_getaffinity", raising=False)
    monkeypatch.setattr(ingest_run.os, "cpu_count", lambda: 4)
    assert default_workers(10 * 1024**3) == 3
    monkeypatch.setattr(ingest_run.os, "cpu_count", lambda: None)
    assert default_workers(10 * 1024**3) == 0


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


def _bucket_read(bucket: str) -> dict[str, object]:
    return {
        "eventVersion": "1.08",
        "eventTime": "2026-12-07T09:00:00Z",
        "eventSource": "s3.amazonaws.com",
        "eventName": "GetObject",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.7",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/dev", "userName": "dev"},
        "requestParameters": {"bucketName": bucket, "key": "a.txt"},
        "eventType": "AwsApiCall",
        "recipientAccountId": "111122223333",
    }


@pytest.mark.parametrize("workers", [0, 2])
def test_records_that_share_a_line_are_all_stored(tmp_path: Path, workers: int) -> None:
    # Reads of different buckets in the same second hash alike, since the bucket is not
    # part of the content hash. When one line held them all they used to share an id and
    # only the first was stored. The first line is longer than one batch of records.
    logs = tmp_path / "logs"
    logs.mkdir()
    first = [_bucket_read(f"bucket-{n}") for n in range(ingest_run._BATCH_RECORDS + 5)]
    second = [_bucket_read("bucket-0"), _bucket_read("bucket-1")]
    (logs / "trail.jsonl").write_text(json.dumps(first) + "\n" + json.dumps(second) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / f"case{workers}.duckdb")
    try:
        report = ingest_paths(store, [logs], workers=workers)
        rows = store.execute(
            "SELECT src_line, count(*), count(DISTINCT target_resource) FROM events GROUP BY 1 ORDER BY 1"
        )
        assert rows.fetchall() == [(1, len(first), len(first)), (2, 2, 2)]
        assert report.stored == len(first) + 2
        # Reading the file again replaces its rows rather than adding a second copy.
        ingest_paths(store, [logs], workers=workers)
        assert store.execute("SELECT count(*) FROM events").fetchone() == (len(first) + 2,)
    finally:
        store.close()


def test_joined_cloudtrail_files_are_stored(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    lines = [{"Records": [_bucket_read("bucket-a"), _bucket_read("bucket-b")]}, {"Records": [_bucket_read("bucket-c")]}]
    (logs / "trail.jsonl").write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    try:
        report = ingest_paths(store, [logs], workers=0)
        rows = store.execute("SELECT event_provider, src_line, target_resource FROM events ORDER BY target_resource")
        assert rows.fetchall() == [("aws", 1, "bucket-a"), ("aws", 1, "bucket-b"), ("aws", 2, "bucket-c")]
        assert report.stored == 3
    finally:
        store.close()


def test_files_that_store_nothing_are_reported_with_a_reason(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "a_broken.jsonl").write_text("{not json\n{still not\n", encoding="utf-8")
    (logs / "b_empty_records.jsonl").write_text("{}\n{}\n", encoding="utf-8")
    (logs / "c_both.jsonl").write_text("{}\n{not json\n", encoding="utf-8")
    (logs / "d_good.jsonl").write_text(_signin(1) + "\n", encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        report = ingest_paths(store, [logs], workers=0, limit_errors=2)
    assert {item["path"]: item["reason"] for item in report.empty_files} == {
        "a_broken.jsonl": "malformed",
        "b_empty_records.jsonl": "no_timestamp_no_action",
        "c_both.jsonl": "malformed_and_skipped",
    }
    assert (report.stored, report.malformed, report.skipped_records) == (1, 3, 3)
    assert report.skip_reasons == {"no_timestamp_no_action": 3}
    # Only the first errors are kept, so a large broken export cannot fill the report.
    assert len(report.errors) == 2


def test_a_record_that_cannot_be_normalized_is_counted_not_fatal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "SigninLogs.jsonl").write_text(_signin(1) + "\n" + _signin(2) + "\n", encoding="utf-8")
    real = ingest_run.normalize_events

    def flaky(record: dict[str, object], path: Path, line_no: int) -> Any:
        if line_no == 1:
            raise RuntimeError("unexpected shape")
        return real(record, path, line_no)

    monkeypatch.setattr(ingest_run, "normalize_events", flaky)
    with CaseStore(tmp_path / "case.duckdb") as store:
        report = ingest_paths(store, [logs], workers=0)
    assert (report.stored, report.malformed) == (1, 1)
    assert report.errors == [{"path": str((logs / "SigninLogs.jsonl").resolve()), "line": 1, "error": "normalize"}]


def test_a_file_that_cannot_be_sized_counts_as_empty(tmp_path: Path) -> None:
    assert ingest_run._size(tmp_path / "gone.jsonl") == 0
