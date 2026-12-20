"""Path classification for exports. Some dataset trees are refused outright."""

from __future__ import annotations

import re
from pathlib import Path

# These trees can contain live attacker tools or full packet captures. Huntwright does not read them.
FORBIDDEN_PARTS = frozenset(
    {
        "memory dumps",
        "forensics image",
        "forensics triage",
        "network logs & pcaps",
    }
)

# Directory snapshots: a folder named entra-state or azure-state, or with a tenant or
# subscription label between, such as entra-contoso-state.
_INVENTORY_DIR = re.compile(r"(entra|azure)(-[a-z0-9_.]+)?-state")

SKIP_FILE_NAMES = frozenset(
    {
        "manifest.json",
        "progress.json",
        "source-inventory.json",
        "sha256sums",
        "mailboxes.json",
        "dataset.json",
        "security-alerts-manifest.json",
    }
)

LOG_SUFFIXES = (
    ".jsonl.gz",
    ".ndjson.gz",
    ".json.gz",
    ".tsv.gz",
    ".xml.gz",
    ".log.gz",
    ".jsonl",
    ".ndjson",
    ".json",
    ".tsv",
    ".xml",
    ".log",
    ".evtx",
)

# Syslog text files keep the names the system gave them, with no log suffix: auth.log,
# secure, syslog and messages, and their rotations (auth.log.1, secure-20261214,
# syslog.2.gz).
_SYSLOG_NAME = re.compile(
    r"(?:auth\.log|syslog|messages|secure|kern\.log|daemon\.log|user\.log|cron|maillog|mail\.log)"
    r"(?:[.-]\d{1,8})?(?:\.gz)?"
)

_CASE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


class PathRefusal(ValueError):
    pass


def path_parts_lower(path: Path) -> list[str]:
    return [part.casefold() for part in path.parts]


def is_forbidden(path: Path) -> bool:
    return any(part in FORBIDDEN_PARTS for part in path_parts_lower(path))


def is_inventory(path: Path) -> bool:
    parts = path_parts_lower(path)
    if any(_INVENTORY_DIR.fullmatch(part) for part in parts):
        return True
    return path.name.casefold() == "mailboxes.json"


def is_log_file(path: Path) -> bool:
    name = path.name.casefold()
    if name in SKIP_FILE_NAMES or name.startswith("."):
        return False
    return any(name.endswith(suffix) for suffix in LOG_SUFFIXES) or is_syslog_name(path)


def is_syslog_name(path: Path) -> bool:
    return _SYSLOG_NAME.fullmatch(path.name.casefold()) is not None


def dataset_name(path: Path) -> str:
    name = path.name
    for suffix in LOG_SUFFIXES:
        if name.lower().endswith(suffix):
            name = name[: -len(suffix)]
            break
    lowered = name.lower()
    if lowered.startswith("logs-") or lowered.startswith("metrics-"):
        # Elastic data streams are named type-dataset-namespace, and neither dataset nor
        # namespace may contain a hyphen, so the namespace is the last part.
        body = name.split("-", 1)[1]
        if "-" in body:
            body = body.rsplit("-", 1)[0]
        return body
    return name


def ensure_case_name(name: str) -> str:
    if not _CASE_NAME.fullmatch(name):
        raise ValueError(
            "case name must start with a letter or digit and contain only letters, digits, '.', '_' or '-'"
        )
    return name


def case_db_path(case: str, root: Path, *, create: bool = True) -> Path:
    """Path of a case database. Only ingest creates a case; other commands need it to exist,
    so a mistyped case name fails instead of reporting an empty case as clean."""
    ensure_case_name(case)
    directory = root / case
    path = directory / "case.duckdb"
    if not create:
        if not path.is_file():
            raise ValueError(f"no case named {case} in {root}; ingest logs into it first")
        return path
    directory.mkdir(parents=True, exist_ok=True)
    return path


def iter_log_files(inputs: list[Path]) -> tuple[list[Path], list[tuple[str, str]], list[Path]]:
    """Return event files, skips, and inventory snapshots. Raise if an input root is forbidden."""
    files: list[Path] = []
    skipped: list[tuple[str, str]] = []
    inventory: list[Path] = []
    seen: set[Path] = set()

    def consider(path: Path) -> None:
        resolved = path.resolve()
        if resolved in seen:
            return
        if is_forbidden(path):
            raise PathRefusal(
                f"refusing to read '{path}' because it is under a memory, disk, triage, or packet-capture tree"
            )
        if path.is_dir():
            # A folder named twice is walked once, so its skips are not reported twice.
            seen.add(resolved)
            for child in sorted(path.rglob("*")):
                if not child.is_file():
                    continue
                if is_forbidden(child):
                    skipped.append((str(child), "forbidden_tree"))
                    continue
                if is_inventory(child):
                    if is_log_file(child):
                        resolved_child = child.resolve()
                        if resolved_child not in seen:
                            seen.add(resolved_child)
                            inventory.append(child)
                    else:
                        skipped.append((str(child), "inventory_snapshot"))
                    continue
                if is_log_file(child):
                    resolved_child = child.resolve()
                    if resolved_child not in seen:
                        seen.add(resolved_child)
                        files.append(child)
                elif child.suffix.lower() not in {".md", ".txt"} and child.name not in SKIP_FILE_NAMES:
                    # Ignore checksums and docs quietly. Record other unexpected files.
                    if child.suffix.lower() in {".zip", ".raw", ".cap", ".pcap", ".vhd", ".zst"}:
                        skipped.append((str(child), "unsupported_binary"))
            return
        if not path.is_file():
            skipped.append((str(path), "missing"))
            return
        if is_inventory(path):
            if is_log_file(path):
                seen.add(resolved)
                inventory.append(path)
            else:
                skipped.append((str(path), "inventory_snapshot"))
            return
        if not is_log_file(path):
            skipped.append((str(path), "unsupported_type"))
            return
        seen.add(resolved)
        files.append(path)

    for item in inputs:
        consider(item)
    return files, skipped, inventory
