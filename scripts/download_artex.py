#!/usr/bin/env python3
"""Opt-in download of AIR-DS-2026-001 log exports.

Downloads only Azure Logs/* and ELK Logs/*. Memory dumps, disk images, triage
collections, and packet captures are not selectable. Authenticate with HF_TOKEN
in the environment. Do not put the token on the command line.

The dataset is CC BY-NC 4.0 and contains captured credentials. The default
destination, data/artex, is gitignored.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tracewright.corpus import CorpusError, assert_destination, download  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Download AIR-DS-2026-001 Azure and ELK logs.")
    parser.add_argument("--dest", default="data/artex", help="gitignored directory, or a path outside the repo")
    parser.add_argument("--only", choices=("all", "azure", "elk"), default="all")
    parser.add_argument(
        "--i-accept-cc-by-nc",
        action="store_true",
        help="required: you accept the dataset's CC BY-NC 4.0 terms",
    )
    args = parser.parse_args()
    dest = Path(args.dest)
    try:
        if (ROOT / ".git").is_dir():
            assert_destination(dest if dest.is_absolute() else ROOT / dest, ROOT)
        download(dest if dest.is_absolute() else ROOT / dest, args.only, accept_terms=args.i_accept_cc_by_nc)
    except CorpusError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"downloaded into {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
