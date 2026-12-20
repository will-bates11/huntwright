"""Which paths ingest reads, skips or refuses, and where a case lives."""

from __future__ import annotations

from pathlib import Path

import pytest

from huntwright.files import PathRefusal, case_db_path, dataset_name, is_log_file, iter_log_files


def _touch(path: Path, text: str = "{}\n") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_a_folder_is_sorted_into_logs_inventory_and_skips(tmp_path: Path) -> None:
    root = tmp_path / "export"
    log = _touch(root / "SigninLogs.jsonl")
    auth = _touch(root / "linux" / "auth.log.1", "x\n")
    _touch(root / "notes.md")
    _touch(root / "manifest.json")
    _touch(root / ".hidden.jsonl")
    _touch(root / "image.zip")
    _touch(root / "unknown.bin")
    dump = _touch(root / "Memory Dumps" / "host.jsonl")
    users = _touch(root / "entra-contoso-state" / "users.jsonl")
    readme = _touch(root / "entra-contoso-state" / "readme.bin")
    files, skipped, inventory = iter_log_files([root, root])
    assert sorted(files) == sorted([log, auth])
    assert inventory == [users]
    assert sorted(skipped) == sorted(
        [
            (str(dump), "forbidden_tree"),
            (str(readme), "inventory_snapshot"),
            (str(root / "image.zip"), "unsupported_binary"),
        ]
    )


def test_single_paths_are_judged_one_by_one(tmp_path: Path) -> None:
    log = _touch(tmp_path / "AuditLogs.jsonl")
    mailboxes = _touch(tmp_path / "mailboxes.json")
    other = _touch(tmp_path / "azure-state" / "notes.bin")
    odd = _touch(tmp_path / "picture.png")
    missing = tmp_path / "gone.jsonl"
    files, skipped, inventory = iter_log_files([log, log, mailboxes, other, odd, missing])
    assert files == [log]
    assert inventory == []
    assert skipped == [
        # Kept out of the events, but nothing reads it yet.
        (str(mailboxes), "inventory_snapshot"),
        (str(other), "inventory_snapshot"),
        (str(odd), "unsupported_type"),
        (str(missing), "missing"),
    ]


def test_a_forbidden_path_named_directly_is_refused(tmp_path: Path) -> None:
    capture = _touch(tmp_path / "Network Logs & PCAPs" / "flows.jsonl")
    with pytest.raises(PathRefusal, match="refusing to read"):
        iter_log_files([capture])


def test_log_names() -> None:
    assert is_log_file(Path("a/SigninLogs.JSONL.GZ"))
    assert is_log_file(Path("secure-20261207.gz"))
    assert not is_log_file(Path("progress.json"))
    assert not is_log_file(Path(".SigninLogs.jsonl"))
    assert dataset_name(Path("SigninLogs.jsonl.gz")) == "SigninLogs"
    assert dataset_name(Path("logs-system.auth-default.ndjson")) == "system.auth"
    assert dataset_name(Path("metrics-cpu.json")) == "cpu"
    assert dataset_name(Path("auth.log")) == "auth"
    assert dataset_name(Path("secure")) == "secure"


def test_case_paths(tmp_path: Path) -> None:
    for bad in ("", "../up", "a/b", "-lead", "sp ace"):
        with pytest.raises(ValueError, match="case name must"):
            case_db_path(bad, tmp_path)
    with pytest.raises(ValueError, match="no case named fresh"):
        case_db_path("fresh", tmp_path, create=False)
    assert not (tmp_path / "fresh").exists()
    path = case_db_path("fresh", tmp_path)
    assert path == tmp_path / "fresh" / "case.duckdb" and path.parent.is_dir()
