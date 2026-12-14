#!/usr/bin/env python3
"""Check the Sigma engine against SigmaHQ's regression samples.

SigmaHQ ships, beside many rules, a recorded Windows event log (.evtx) that the rule must
match, under regression_data/ in its repository. This script reads a local checkout of
that repository, so no rule or sample is copied into Tracewright. For every evtx test it
compiles the rule, ingests the sample into a fresh case, runs that one rule and records
whether it alerted.

Results per test:
  caught       the rule compiled and alerted as the test expects
  missed       the rule compiled but did not alert (or alerted where none was expected)
  unsupported  Tracewright refused the rule (log source or construct it cannot run)
  partial      the rule compiled but checks a field Tracewright does not keep, and missed
  unreadable   the test, rule or sample could not be read

The exit status is 0 when the run finished, 2 when the checkout could not be read. Misses
do not fail the run: the numbers are a measurement, not a gate.

usage: python scripts/bench_sigma_regression.py --sigma DIR [--only TEXT] [--json]
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tracewright.detect.run import run_detections  # noqa: E402
from tracewright.detect.sigma import RuleError, compile_rule_file  # noqa: E402
from tracewright.ingest.run import ingest_paths  # noqa: E402
from tracewright.store import CaseStore  # noqa: E402

RULE_DIRS = ("rules", "rules-emerging-threats", "rules-threat-hunting", "rules-dfir", "rules-compliance")
MAX_SAMPLE_BYTES = 64 * 1024 * 1024


@dataclass
class Result:
    rule_id: str
    group: str
    status: str
    expected: int
    alerts: int = 0
    note: str = ""


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root)
    except ValueError:
        return False
    return True


def index_rules(sigma: Path) -> dict[str, Path]:
    """Rule files of the checkout by rule id."""
    found: dict[str, Path] = {}
    for name in RULE_DIRS:
        base = sigma / name
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.yml")):
            if not path.is_file() or path.is_symlink() or not _inside(path, sigma):
                continue
            try:
                doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, yaml.YAMLError):
                continue
            if isinstance(doc, dict) and isinstance(doc.get("id"), str):
                found.setdefault(doc["id"], path)
    return found


def _tests(info: Path) -> tuple[list[str], list[dict[str, object]]]:
    doc = yaml.safe_load(info.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        return [], []
    ids = [
        str(item["id"])
        for item in doc.get("rule_metadata") or []
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    ]
    tests = [item for item in doc.get("regression_tests_info") or [] if isinstance(item, dict)]
    return ids, tests


def run_one(rule: Path, sample: Path, rule_id: str, work: Path) -> int:
    rules = work / "rules"
    inputs = work / "in"
    rules.mkdir()
    inputs.mkdir()
    shutil.copyfile(rule, rules / "rule.yml")
    shutil.copyfile(sample, inputs / "sample.evtx")
    with CaseStore(work / "case.duckdb") as store:
        ingest_paths(store, [inputs], workers=0)
        _report, alerts = run_detections(store, [rules])
    return sum(1 for alert in alerts if alert.analytic_id == f"sigma:{rule_id}")


def bench(sigma: Path, only: str = "") -> list[Result]:
    regression = sigma / "regression_data"
    if not regression.is_dir():
        raise SystemExit(f"no regression_data directory under {sigma}")
    rules = index_rules(sigma)
    results: list[Result] = []
    for info in sorted(regression.rglob("info.yml")):
        group = str(info.parent.parent.relative_to(regression))
        if only and only not in str(info.parent.relative_to(regression)):
            continue
        try:
            ids, tests = _tests(info)
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            results.append(Result("", group, "unreadable", 0, note="info.yml"))
            continue
        for rule_id in ids:
            for test in tests:
                if test.get("type") != "evtx":
                    continue
                expected = test.get("match_count")
                expected = expected if isinstance(expected, int) and expected >= 0 else 1
                results.append(_judge(sigma, rules, rule_id, group, test, expected))
    return results


def _judge(
    sigma: Path, rules: dict[str, Path], rule_id: str, group: str, test: dict[str, object], expected: int
) -> Result:
    rule = rules.get(rule_id)
    sample = sigma / str(test.get("path") or "")
    if rule is None:
        return Result(rule_id, group, "unreadable", expected, note="rule not found")
    if not sample.is_file() or sample.is_symlink() or not _inside(sample, sigma):
        return Result(rule_id, group, "unreadable", expected, note="sample not found")
    if sample.stat().st_size > MAX_SAMPLE_BYTES:
        return Result(rule_id, group, "unreadable", expected, note="sample too large")
    try:
        compiled = compile_rule_file(rule)
    except RuleError as exc:
        return Result(rule_id, group, "unsupported", expected, note=str(exc)[:200])
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        return Result(rule_id, group, "unreadable", expected, note=type(exc).__name__)
    with tempfile.TemporaryDirectory(prefix="tw-sigma-") as tmp:
        alerts = run_one(rule, sample, rule_id, Path(tmp))
    hit = alerts > 0 if expected > 0 else alerts == 0
    if hit:
        return Result(rule_id, group, "caught", expected, alerts)
    if compiled.unknown_fields:
        return Result(rule_id, group, "partial", expected, alerts, note=",".join(compiled.unknown_fields)[:200])
    return Result(rule_id, group, "missed", expected, alerts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SigmaHQ regression samples through Tracewright.")
    parser.add_argument("--sigma", type=Path, required=True, help="local checkout of the SigmaHQ repository")
    parser.add_argument("--only", default="", help="only tests whose directory contains this text")
    parser.add_argument("--json", action="store_true", help="print one JSON object per test")
    args = parser.parse_args(argv)
    sigma = args.sigma.resolve()
    if not sigma.is_dir():
        print(f"not a directory: {sigma}", file=sys.stderr)
        return 2
    results = bench(sigma, args.only)
    if args.json:
        for result in results:
            print(json.dumps(asdict(result), sort_keys=True))
    totals: Counter[str] = Counter(result.status for result in results)
    groups: dict[str, Counter[str]] = {}
    for result in results:
        groups.setdefault(result.group, Counter())[result.status] += 1
    for group in sorted(groups):
        counts = groups[group]
        line = " ".join(f"{name}={counts[name]}" for name in sorted(counts))
        print(f"{group}: {line}")
    print("total: " + " ".join(f"{name}={totals[name]}" for name in sorted(totals)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
