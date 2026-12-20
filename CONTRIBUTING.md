# Contributing

## Setup

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
bash scripts/check.sh
```

Python 3.12 is the version CI runs, on Linux and Windows. On Windows, run the gate from Git Bash.

## Scope

Keep changes focused. Do not present planned behavior as implemented. When a user-visible change lands, update [What is implemented](docs/capabilities.md) and [Limitations](docs/limitations.md), the README where its summary changes, and the [changelog](CHANGELOG.md).

## Data

Do not commit dataset files, log excerpts, case databases, or derived records from a real or sample tenant. Tests use synthetic fixtures. If a report or fixture needs a secret-shaped string, use an obvious fake and assert that the stored and exported text does not contain it.

Keep downloaded test data under `data/` (gitignored) or outside the repository. Do not download memory dumps, disk images, triage collections, or packet captures into a Huntwright workflow.

## Commits

Write a short message that describes the change. Do not add trailers that attribute the change to someone other than the author.

If your environment injects commit trailers, point Git at this repository's hook directory before committing:

```bash
git config core.hooksPath .githooks
```

That directory is intentionally empty.

## Gate

`bash scripts/check.sh` is the same gate CI runs: format, lint, types, tests with coverage, dependency audit, and a scan for Unicode em dashes.

The tests run under [coverage.py](https://coverage.readthedocs.io/), counting lines and branches, including code that runs in ingest worker processes. The gate fails if the total falls below 90% (`fail_under` in `pyproject.toml`), and prints the lines no test reaches in each file that has any. To see them without the rest of the gate:

```bash
coverage erase && coverage run -m pytest && coverage combine && coverage report
```

New code should come with tests for it; a change that lowers a file's figure should say why in the commit.
