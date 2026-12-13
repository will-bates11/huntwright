"""Walk exports, normalize them, and load a case."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, tzinfo
from pathlib import Path

from tracewright.files import PathRefusal, iter_log_files
from tracewright.ingest.inventory import load_inventory_files
from tracewright.ingest.normalize import normalize
from tracewright.ingest.read import ReadError, iter_records
from tracewright.models import Event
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


def ingest_paths(
    store: CaseStore, inputs: list[Path], *, limit_errors: int = 50, text_zone: tzinfo = UTC
) -> IngestReport:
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
    for path in files:
        try:
            stored, malformed, skipped_records, provider_counts = _load_file(
                store, path, report, limit_errors, text_zone
            )
        except Exception as exc:
            report.files_failed += 1
            _remember_error(report, path, 0, type(exc).__name__, limit_errors)
            log.warning("failed file %s (%s)", path, type(exc).__name__)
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
    store.meta_set("ingest_report", report.to_json())
    store.meta_set("dedupe_count", "")
    return report


def _load_file(
    store: CaseStore,
    path: Path,
    report: IngestReport,
    limit_errors: int,
    text_zone: tzinfo,
) -> tuple[int, int, int, dict[str, int]]:
    resolved = path.resolve()
    src = str(resolved)
    store.delete_source(src)
    batch: list[Event] = []
    malformed = 0
    skipped = 0
    providers: dict[str, int] = {}

    def flush() -> int:
        if not batch:
            return 0
        written = store.insert_events(batch)
        batch.clear()
        return written

    stored = 0
    for item in iter_records(resolved, text_zone=text_zone):
        if isinstance(item, ReadError):
            malformed += 1
            report.records += 1
            _remember_error(report, resolved, item.line_no, item.error, limit_errors)
            continue
        line_no, record = item
        report.records += 1
        try:
            event = normalize(record, resolved, line_no)
        except Exception:
            malformed += 1
            _remember_error(report, resolved, line_no, "normalize", limit_errors)
            continue
        if event is None:
            skipped += 1
            report.skip_reasons["no_timestamp_no_action"] = report.skip_reasons.get("no_timestamp_no_action", 0) + 1
            continue
        providers[event.event_provider] = providers.get(event.event_provider, 0) + 1
        batch.append(event)
        if len(batch) >= 4000:
            stored += flush()
    stored += flush()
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
