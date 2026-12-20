"""Walk exports, normalize them, and load a case."""

from __future__ import annotations

import json
import logging
import multiprocessing
import os
from collections import deque
from concurrent.futures import BrokenExecutor, Executor, Future, ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, tzinfo
from pathlib import Path

from tracewright.files import PathRefusal, iter_log_files
from tracewright.ingest.inventory import load_inventory_files
from tracewright.ingest.normalize import normalize_events
from tracewright.ingest.read import ReadError, iter_records
from tracewright.models import line_copy_id
from tracewright.schema import COLUMN_NAMES
from tracewright.store import CaseStore

log = logging.getLogger("tracewright.ingest")


@dataclass
class IngestReport:
    files_seen: int = 0
    files_ingested: int = 0
    files_failed: int = 0
    records: int = 0
    stored: int = 0
    malformed: int = 0
    skipped_records: int = 0
    skipped_files: list[dict[str, str]] = field(default_factory=list)
    errors: list[dict[str, object]] = field(default_factory=list)
    by_provider: dict[str, int] = field(default_factory=dict)
    skip_reasons: dict[str, int] = field(default_factory=dict)
    empty_files: list[dict[str, object]] = field(default_factory=list)
    inventory_files: int = 0
    inventory_stored: int = 0
    inventory_unrecognized: int = 0
    text_time_zone: str = "UTC"

    def to_json(self) -> str:
        return json.dumps(
            {
                "files_seen": self.files_seen,
                "files_ingested": self.files_ingested,
                "files_failed": self.files_failed,
                "records": self.records,
                "stored": self.stored,
                "malformed": self.malformed,
                "skipped_records": self.skipped_records,
                "skipped_files": self.skipped_files[:200],
                "errors": self.errors[:200],
                "by_provider": self.by_provider,
                "skip_reasons": self.skip_reasons,
                "empty_files": self.empty_files[:50],
                "inventory_files": self.inventory_files,
                "inventory_stored": self.inventory_stored,
                "inventory_unrecognized": self.inventory_unrecognized,
                "text_time_zone": self.text_time_zone,
            },
            indent=2,
        )


# Records are normalized in batches; the main process reads files and writes the case.
_BATCH_RECORDS = 2000
_INSERT_ROWS = 20_000
# Inputs smaller than this are normalized in the main process: starting workers costs
# more than it saves.
_PARALLEL_MIN_BYTES = 32 * 1024 * 1024
_MAX_WORKERS = 8
# Upper bound on an explicit request, to keep a typo from starting thousands of processes.
MAX_WORKERS_ALLOWED = 64

# A normalized record: ("ok", line, provider, rows), ("skip", line, "", []) or
# ("error", line, "", []). A record can hold several events, one row each.
_Outcome = tuple[str, int, str, list[tuple[object, ...]]]


def default_workers(inputs_bytes: int) -> int:
    """Worker processes for an ingest of this many bytes: 0 means normalize in-process."""
    if inputs_bytes < _PARALLEL_MIN_BYTES:
        return 0
    # Looked up by name because macOS and Windows do not have it.
    affinity = getattr(os, "sched_getaffinity", None)
    cpus = len(affinity(0)) if affinity is not None else os.cpu_count() or 1
    # One core stays with the main process, which reads files and writes the case.
    workers = min(cpus - 1, _MAX_WORKERS)
    return workers if workers >= 2 else 0


def ingest_paths(
    store: CaseStore,
    inputs: list[Path],
    *,
    limit_errors: int = 50,
    text_zone: tzinfo = UTC,
    workers: int | None = None,
) -> IngestReport:
    """Load inputs into the case.

    workers is the number of processes that normalize records: None picks one from the
    input size and CPU count, 0 normalizes in this process. The result is the same
    either way, because batches are written in file and line order.
    """
    if workers is not None and not 0 <= workers <= MAX_WORKERS_ALLOWED:
        raise ValueError(f"workers must be from 0 to {MAX_WORKERS_ALLOWED}")
    report = IngestReport(text_time_zone=str(text_zone))
    try:
        files, skipped, inventory = iter_log_files(inputs)
    except PathRefusal:
        raise
    report.skipped_files = [{"path": path, "reason": reason} for path, reason in skipped]
    report.files_seen = len(files) + len(skipped) + len(inventory)
    if inventory:
        stored, unrecognized, malformed = load_inventory_files(store, inventory)
        report.inventory_files = len(inventory)
        report.inventory_stored = stored
        report.inventory_unrecognized = unrecognized
        report.malformed += malformed
    if workers is None:
        workers = default_workers(sum(_size(path) for path in files))
    pool = _make_pool(workers) if workers and files else None
    try:
        for path in files:
            try:
                stored, malformed, skipped_records, provider_counts = _load_file(
                    store, path, report, limit_errors, text_zone, pool, max(2 * workers, 1)
                )
            except Exception as exc:
                report.files_failed += 1
                _remember_error(report, path, 0, type(exc).__name__, limit_errors)
                log.warning("failed file %s (%s)", path, type(exc).__name__)
                if isinstance(exc, BrokenExecutor) and pool is not None:
                    # A worker died (for example, killed for memory). Finish in-process.
                    pool.shutdown(wait=False, cancel_futures=True)
                    pool = None
                continue
            report.files_ingested += 1
            report.stored += stored
            report.malformed += malformed
            report.skipped_records += skipped_records
            for provider, count in provider_counts.items():
                report.by_provider[provider] = report.by_provider.get(provider, 0) + count
            log.info(
                "ingested %s stored=%s malformed=%s skipped=%s",
                path.name,
                stored,
                malformed,
                skipped_records,
            )
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
    store.meta_set("ingest_report", report.to_json())
    store.meta_set("dedupe_count", "")
    return report


def _make_pool(workers: int) -> Executor:
    # spawn, not fork: the DuckDB connection in this process runs its own threads.
    return ProcessPoolExecutor(max_workers=workers, mp_context=multiprocessing.get_context("spawn"))


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def _normalize_batch(src: str, items: list[tuple[int, dict[str, object]]]) -> list[_Outcome]:
    """Normalize records into store rows. Runs in a worker process or in-process."""
    path = Path(src)
    out: list[_Outcome] = []
    for line_no, record in items:
        try:
            events = normalize_events(record, path, line_no)
        except Exception:
            out.append(("error", line_no, "", []))
            continue
        if not events:
            out.append(("skip", line_no, "", []))
            continue
        out.append(("ok", line_no, events[0].event_provider, [event.as_tuple() for event in events]))
    return out


_EVENT_ID = COLUMN_NAMES.index("event_id")


def _distinct_in_line(values: tuple[object, ...], seen: dict[object, int]) -> tuple[object, ...]:
    event_id = values[_EVENT_ID]
    copy = seen.get(event_id, 0)
    seen[event_id] = copy + 1
    if not copy:
        return values
    return (*values[:_EVENT_ID], line_copy_id(str(event_id), copy), *values[_EVENT_ID + 1 :])


def _load_file(
    store: CaseStore,
    path: Path,
    report: IngestReport,
    limit_errors: int,
    text_zone: tzinfo,
    pool: Executor | None = None,
    in_flight: int = 1,
) -> tuple[int, int, int, dict[str, int]]:
    resolved = path.resolve()
    src = str(resolved)
    store.delete_source(src)
    rows: list[tuple[object, ...]] = []
    malformed = 0
    skipped = 0
    stored = 0
    providers: dict[str, int] = {}
    # Each entry keeps read errors in place between the records sent to be normalized,
    # so outcomes are handled in the order the file holds them.
    pending: deque[tuple[list[tuple[int, dict[str, object]] | ReadError], Future[list[_Outcome]] | None]] = deque()

    # Ids seen in the source line being read, so records in one line never share an id.
    line_ids: dict[object, int] = {}
    current_line = 0

    def finish(chunk: list[tuple[int, dict[str, object]] | ReadError], outcomes: list[_Outcome]) -> None:
        nonlocal malformed, skipped, stored, current_line
        results = iter(outcomes)
        for item in chunk:
            report.records += 1
            if isinstance(item, ReadError):
                malformed += 1
                _remember_error(report, resolved, item.line_no, item.error, limit_errors)
                continue
            kind, line_no, provider, row = next(results)
            if kind == "error":
                malformed += 1
                _remember_error(report, resolved, line_no, "normalize", limit_errors)
            elif kind == "skip" or not row:
                skipped += 1
                report.skip_reasons["no_timestamp_no_action"] = report.skip_reasons.get("no_timestamp_no_action", 0) + 1
            else:
                providers[provider] = providers.get(provider, 0) + len(row)
                if line_no != current_line:
                    line_ids.clear()
                    current_line = line_no
                rows.extend(_distinct_in_line(values, line_ids) for values in row)
        if len(rows) >= _INSERT_ROWS:
            stored += store.insert_rows(rows)
            rows.clear()

    def submit(chunk: list[tuple[int, dict[str, object]] | ReadError]) -> None:
        records = [item for item in chunk if not isinstance(item, ReadError)]
        if pool is None:
            finish(chunk, _normalize_batch(src, records))
            return
        pending.append((chunk, pool.submit(_normalize_batch, src, records) if records else None))
        while len(pending) > in_flight:
            drain_one()

    def drain_one() -> None:
        chunk, future = pending.popleft()
        finish(chunk, future.result() if future is not None else [])

    try:
        chunk: list[tuple[int, dict[str, object]] | ReadError] = []
        for item in iter_records(resolved, text_zone=text_zone):
            chunk.append(item)
            if len(chunk) >= _BATCH_RECORDS:
                submit(chunk)
                chunk = []
        if chunk:
            submit(chunk)
        while pending:
            drain_one()
    finally:
        for _chunk, future in pending:
            if future is not None:
                future.cancel()
    if rows:
        stored += store.insert_rows(rows)
    seen = stored + malformed + skipped
    if stored == 0 and seen > 0 and len(report.empty_files) < 50:
        if malformed and skipped:
            reason = "malformed_and_skipped"
        elif malformed:
            reason = "malformed"
        elif skipped:
            reason = "no_timestamp_no_action"
        else:
            reason = "unparsed"
        report.empty_files.append(
            {"path": path.name, "records": seen, "malformed": malformed, "skipped": skipped, "reason": reason}
        )
        log.warning("stored no rows from %s (%s records)", path.name, seen)
    return stored, malformed, skipped, providers


def _remember_error(report: IngestReport, path: Path, line_no: int, error: str, limit: int) -> None:
    if len(report.errors) >= limit:
        return
    report.errors.append({"path": str(path), "line": line_no, "error": error})
