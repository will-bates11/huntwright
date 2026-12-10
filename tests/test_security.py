from pathlib import Path

import pytest

from tracewright.corpus import CorpusError, assert_destination, patterns_for
from tracewright.files import PathRefusal, iter_log_files
from tracewright.hunt import HuntError, run_hunt
from tracewright.store import CaseStore
from tracewright.web.server import RemoteBindError, serve


def test_hunt_rejects_writes_and_file_reads(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    store.rebuild_deduped(force=True)
    with pytest.raises(HuntError):
        run_hunt(store, "DELETE FROM events")
    with pytest.raises(HuntError):
        run_hunt(store, "SELECT * FROM read_json('secrets.json')")
    # A search string may contain the word delete.
    result = run_hunt(store, "SELECT 'delete' AS word FROM events_deduped")
    assert result["rows"] == [] or result["columns"] == ["word"]
    store.close()


def test_forbidden_tree_and_inventory(tmp_path: Path) -> None:
    root = tmp_path / "Memory Dumps"
    root.mkdir()
    (root / "host.raw").write_text("nope", encoding="utf-8")
    with pytest.raises(PathRefusal):
        iter_log_files([root])
    parent = tmp_path / "export"
    snapshot = parent / "entra-mizan-state"
    snapshot.mkdir(parents=True)
    (snapshot / "users.jsonl").write_text("{}\n", encoding="utf-8")
    (parent / "SigninLogs.jsonl").write_text("{}\n", encoding="utf-8")
    files, skipped, inventory = iter_log_files([parent])
    assert any(path.name == "SigninLogs.jsonl" for path in files)
    assert any(path.name == "users.jsonl" for path in inventory)
    assert not any(path.name == "users.jsonl" for path in files)
    assert not any("users.jsonl" in path for path, _reason in skipped)


def test_download_allowlist(tmp_path: Path) -> None:
    assert patterns_for("all") == ["Azure Logs/*", "ELK Logs/*"]
    assert patterns_for("azure") == ["Azure Logs/*"]
    with pytest.raises(CorpusError):
        patterns_for("memory dumps")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    visible = repo / "notes"
    visible.mkdir()
    with pytest.raises(CorpusError):
        assert_destination(visible, repo)


def test_server_refuses_public_bind(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    with pytest.raises(RemoteBindError):
        serve(store, "case", "0.0.0.0", 0, allow_remote=False)
    store.close()
