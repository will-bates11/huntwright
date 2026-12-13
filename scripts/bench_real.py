#!/usr/bin/env python3
"""Regression benchmark on Splunk's public attack recordings.

benchmarks/splunk-attack-data.json lists each recording by path and SHA-256 with the
analytics that must alert on it. The recordings are never committed. --download fetches
any that are missing into a gitignored directory and refuses a file whose hash differs.

Each recording is ingested into its own temporary case and detected with the packaged
rules. The exit status is 0 when every expectation holds, 1 when an expected analytic
went quiet or a recording expected to stay quiet raised an alert, and 2 when the
manifest or a recording could not be read. A known miss that starts alerting is
reported as improved and does not fail the run.

usage: python scripts/bench_real.py [--data DIR] [--download] [--json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tracewright.datadir import DataDirError, assert_destination  # noqa: E402
from tracewright.detect.run import packaged_rules_dir, run_detections  # noqa: E402
from tracewright.ingest.run import ingest_paths  # noqa: E402
from tracewright.store import CaseStore  # noqa: E402

MANIFEST = ROOT / "benchmarks" / "splunk-attack-data.json"
# Fixed here rather than read from the manifest, so an edited manifest cannot point the
# downloader at another host.
URL_BASE = "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/"
MAX_BYTES = 64 * 1024 * 1024
_PATH = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+){1,5}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ANALYTIC = re.compile(r"(sigma:)?[A-Za-z0-9._-]{1,80}")


class BenchError(RuntimeError):
    pass


@dataclass(frozen=True)
class Recording:
    path: str
    sha256: str
    size: int
    expect: tuple[str, ...]
    known_miss: bool = False
    note: str = ""


@dataclass
class Outcome:
    recording: Recording
    status: str
    alerted: dict[str, int] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)


def load_manifest(path: Path) -> list[Recording]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BenchError(f"cannot read manifest {path}: {exc}") from exc
    items = doc.get("recordings") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not items:
        raise BenchError("manifest has no recordings")
    recordings: list[Recording] = []
    seen: set[str] = set()
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise BenchError(f"recording {index} is not an object")
        rel = item.get("path")
        sha = item.get("sha256")
        size = item.get("bytes")
        expect = item.get("expect")
        if not isinstance(rel, str) or not _PATH.fullmatch(rel) or ".." in rel.split("/"):
            raise BenchError(f"recording {index} has a bad path")
        if rel in seen:
            raise BenchError(f"recording {rel} is listed twice")
        seen.add(rel)
        if not isinstance(sha, str) or not _SHA256.fullmatch(sha):
            raise BenchError(f"{rel} has a bad sha256")
        if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= MAX_BYTES:
            raise BenchError(f"{rel} has a bad size")
        if not isinstance(expect, list) or not all(isinstance(x, str) and _ANALYTIC.fullmatch(x) for x in expect):
            raise BenchError(f"{rel} has a bad expect list")
        known_miss = item.get("known_miss", False) is True
        if known_miss and expect:
            raise BenchError(f"{rel} is a known miss but expects alerts")
        note = item.get("note", "")
        recordings.append(Recording(rel, sha, size, tuple(expect), known_miss, str(note)))
    return recordings


def _digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()


def verify(recording: Recording, data: Path) -> Path:
    path = data / recording.path
    if not path.is_file():
        raise BenchError(f"{recording.path} is missing; run with --download")
    if path.stat().st_size != recording.size or _digest(path) != recording.sha256:
        raise BenchError(f"{recording.path} does not match its pinned SHA-256")
    return path


def fetch(recording: Recording, data: Path) -> Path:
    target = data / recording.path
    if target.is_file() and target.stat().st_size == recording.size and _digest(target) == recording.sha256:
        return target
    url = URL_BASE + recording.path
    request = urllib.request.Request(url, headers={"User-Agent": "tracewright-bench"})
    # URL_BASE is a fixed https address and the path passed the manifest pattern.
    with urllib.request.urlopen(request, timeout=120) as response:
        body = response.read(recording.size + 1)
    if len(body) != recording.size or hashlib.sha256(body).hexdigest() != recording.sha256:
        raise BenchError(f"{recording.path} downloaded with a different hash; upstream changed")
    target.parent.mkdir(parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".part")
    partial.write_bytes(body)
    os.replace(partial, target)
    return target


def detect_file(path: Path, work: Path) -> dict[str, int]:
    """Alert counts by analytic for one recording in a fresh case."""
    inputs = work / "in"
    inputs.mkdir()
    shutil.copyfile(path, inputs / path.name)
    with CaseStore(work / "case.duckdb") as store:
        ingest_paths(store, [inputs])
        _report, alerts = run_detections(store, packaged_rules_dir())
    counts: dict[str, int] = {}
    for alert in alerts:
        counts[alert.analytic_id] = counts.get(alert.analytic_id, 0) + 1
    return counts


def judge(recording: Recording, alerted: dict[str, int]) -> Outcome:
    if recording.known_miss:
        return Outcome(recording, "improved" if alerted else "known miss", alerted)
    if not recording.expect:
        return Outcome(recording, "false alarm" if alerted else "quiet", alerted)
    missing = [analytic for analytic in recording.expect if analytic not in alerted]
    return Outcome(recording, "regressed" if missing else "caught", alerted, missing)


def run(recordings: list[Recording], data: Path) -> list[Outcome]:
    outcomes: list[Outcome] = []
    for recording in recordings:
        path = verify(recording, data)
        with tempfile.TemporaryDirectory(prefix="tw-bench-") as tmp:
            outcomes.append(judge(recording, detect_file(path, Path(tmp))))
    return outcomes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check Tracewright against pinned public attack recordings.")
    parser.add_argument("--data", default="data/attack_data", help="gitignored directory that holds the recordings")
    parser.add_argument("--manifest", default=str(MANIFEST))
    parser.add_argument("--download", action="store_true", help="fetch missing recordings from Splunk attack_data")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)
    data = Path(args.data)
    try:
        recordings = load_manifest(Path(args.manifest))
        if args.download:
            assert_destination(data, ROOT)
            for recording in recordings:
                fetch(recording, data)
        outcomes = run(recordings, data)
    except (BenchError, DataDirError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    failed = [o for o in outcomes if o.status in {"regressed", "false alarm"}]
    if args.json:
        rows = [
            {"path": o.recording.path, "status": o.status, "alerted": o.alerted, "missing": o.missing} for o in outcomes
        ]
        print(json.dumps(rows, indent=2))
    else:
        for o in outcomes:
            detail = ", ".join(f"{name} x{count}" for name, count in sorted(o.alerted.items())) or "-"
            if o.missing:
                detail += f"  (missing: {', '.join(o.missing)})"
            print(f"{o.status:<12} {o.recording.path:<90} {detail}")
        expected = [o for o in outcomes if o.recording.expect]
        caught = sum(1 for o in expected if o.status == "caught")
        improved = sum(1 for o in outcomes if o.status == "improved")
        summary = f"{caught} of {len(expected)} expected catches held"
        print(f"\n{summary}; {improved} known misses now alert; {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
