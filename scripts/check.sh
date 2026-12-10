#!/usr/bin/env bash
# Local gate. CI runs this same script.
set -euo pipefail
cd "$(dirname "$0")/.."

ruff format --check .
ruff check .
mypy
pytest
pip-audit

if grep -RIn \
  --exclude-dir=.venv \
  --exclude-dir=.git \
  --exclude-dir=data \
  --exclude-dir=cases \
  --exclude-dir=.mypy_cache \
  --exclude-dir=.ruff_cache \
  --exclude-dir=.pytest_cache \
  --exclude-dir=build \
  --exclude-dir=dist \
  -e $'\u2014' .; then
  echo "Remove Unicode em dashes before committing."
  exit 1
fi
