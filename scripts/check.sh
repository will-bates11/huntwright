#!/usr/bin/env bash
# Local gate. CI runs this same script.
set -euo pipefail
cd "$(dirname "$0")/.."

ruff format --check .
ruff check .
mypy
# The tests run under coverage; the report fails the gate below the floor in pyproject.toml.
coverage erase
coverage run -m pytest
coverage combine -q
coverage report
pip-audit

# The em dash as its UTF-8 bytes: $'\u2014' stays literal text under a POSIX locale.
if LC_ALL=C grep -RIn \
  --exclude-dir=.venv \
  --exclude-dir=.git \
  --exclude-dir=data \
  --exclude-dir=cases \
  --exclude-dir=.mypy_cache \
  --exclude-dir=.ruff_cache \
  --exclude-dir=.pytest_cache \
  --exclude-dir=build \
  --exclude-dir=dist \
  -e $'\xe2\x80\x94' .; then
  echo "Remove Unicode em dashes before committing."
  exit 1
fi
