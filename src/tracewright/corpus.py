"""Opt-in downloader for the public AIR-DS-2026-001 log exports.

Only the Azure Logs and ELK Logs trees are requested. Memory dumps, disk images,
triage collections, and packet captures are not valid selections.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

REPO_ID = "r3nzsec/air-ds-2026-001-artex-mizan-chain"
PATTERNS = {
    "azure": "Azure Logs/*",
    "elk": "ELK Logs/*",
}
FORBIDDEN = (
    "memory dumps",
    "forensics image",
    "forensics triage",
    "network logs & pcaps",
    "pcap",
)


class CorpusError(RuntimeError):
    pass


def patterns_for(only: str) -> list[str]:
    if only == "all":
        return [PATTERNS["azure"], PATTERNS["elk"]]
    if only not in PATTERNS:
        raise CorpusError("choose azure, elk, or all")
    lowered = only.casefold()
    if any(part in lowered for part in FORBIDDEN):
        raise CorpusError("that tree is not downloaded by Tracewright")
    return [PATTERNS[only]]


def assert_destination(dest: Path, repo_root: Path | None = None) -> None:
    resolved = dest.resolve()
    text = str(resolved).casefold()
    if any(part in text for part in FORBIDDEN):
        raise CorpusError("destination path looks like a forbidden evidence tree")
    root = repo_root.resolve() if repo_root else None
    if root and (resolved == root or root in resolved.parents):
        # Inside a git checkout the destination must be ignored.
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
            raise CorpusError(
                "destination is inside the repository and is not gitignored; use data/artex or a path outside the repo"
            )


def download(dest: Path, only: str = "all", *, accept_terms: bool = False) -> int:
    if not accept_terms:
        raise CorpusError(
            "pass --i-accept-cc-by-nc after reading the dataset licence. "
            "The corpus is CC BY-NC 4.0 and contains captured credentials."
        )
    if os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN"):
        # The hub client reads the environment. The token is never placed on the command line.
        pass
    includes = patterns_for(only)
    dest.mkdir(parents=True, exist_ok=True)
    command = [
        "hf",
        "download",
        REPO_ID,
        "--repo-type",
        "dataset",
        "--local-dir",
        str(dest),
    ]
    for pattern in includes:
        command.extend(["--include", pattern])
    completed = subprocess.run(command, check=False)
    if completed.returncode != 0:
        raise CorpusError(
            "hf download failed. The dataset is gated: authenticate with HF_TOKEN "
            "from an account that has accepted the dataset terms. "
            "Do not pass the token as an argument."
        )
    return completed.returncode
