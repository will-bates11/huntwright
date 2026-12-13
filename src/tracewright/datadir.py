"""Checks on where downloaded test data may be written.

Recordings and test sets can hold real attacker commands and captured credentials, so they
must never end up in a commit: inside a git checkout the destination has to be ignored.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

# Evidence trees that Tracewright never reads or writes: memory, disk and triage images and
# packet captures can hold live tools and full traffic.
FORBIDDEN = (
    "memory dumps",
    "forensics image",
    "forensics triage",
    "network logs & pcaps",
    "pcap",
)


class DataDirError(RuntimeError):
    pass


def assert_destination(dest: Path, repo_root: Path | None = None) -> None:
    """Refuse an evidence tree, or a folder inside repo_root that git does not ignore."""
    resolved = dest.resolve()
    text = str(resolved).casefold()
    if any(part in text for part in FORBIDDEN):
        raise DataDirError("destination path looks like a forbidden evidence tree")
    root = repo_root.resolve() if repo_root else None
    if root and (resolved == root or root in resolved.parents):
        probe = resolved / ".tracewright-download-probe"
        probe.parent.mkdir(parents=True, exist_ok=True)
        probe.write_text("probe", encoding="utf-8")
        try:
            result = subprocess.run(
                ["git", "check-ignore", "-q", str(probe)],
                cwd=root,
                check=False,
            )
        finally:
            probe.unlink(missing_ok=True)
        if result.returncode != 0:
            raise DataDirError(
                "destination is inside the repository and is not gitignored; use data/ or a path outside the repo"
            )
