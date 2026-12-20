from pathlib import Path

import duckdb
import pytest

from huntwright.datadir import DataDirError, assert_destination
from huntwright.files import PathRefusal, iter_log_files
from huntwright.hunt import HuntError, run_hunt
from huntwright.store import CaseStore
from huntwright.web.server import RemoteBindError, serve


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


def test_hunt_cannot_read_or_write_outside_the_case(tmp_path: Path) -> None:
    outside = tmp_path / "outside.csv"
    outside.write_text("secret\noutside-the-case\n", encoding="utf-8")
    name = outside.as_posix()
    written = (tmp_path / "written.csv").as_posix()
    other = (tmp_path / "other.duckdb").as_posix()
    queries = [
        # A file named as a table needs no function, so no list of function names catches it.
        f"SELECT * FROM '{name}'",
        # File readers the statement check does not list.
        f"SELECT * FROM sniff_csv('{name}')",
        f"SELECT * FROM read_json_objects('{name}')",
        # DuckDB reads \' inside E'...' as a quote. The check does not, and sees no function here.
        f"SELECT E'\\'' || content || '' AS v FROM read_text('{name}')",
        f"SELECT * FROM read_csv('{name}')",
        f"COPY (SELECT 1) TO '{written}'",
        f"ATTACH '{other}' AS other",
        "INSTALL httpfs",
        "SELECT 1; DROP TABLE events",
        "SET enable_external_access = true",
        "",
        " ; ",
    ]
    with CaseStore(tmp_path / "case.duckdb") as store:
        store.rebuild_deduped(force=True)
        for sql in queries:
            with pytest.raises(HuntError):
                run_hunt(store, sql)
        # The database refuses on its own account, not only through the hunt's check.
        for sql in (f"SELECT * FROM '{name}'", f"COPY (SELECT 1) TO '{written}'", f"ATTACH '{other}' AS other"):
            with pytest.raises(duckdb.Error):
                store.execute(sql)
        with pytest.raises(duckdb.Error):
            store.execute("SET enable_external_access = true")
        assert store.execute("SELECT count(*) FROM events").fetchone() == (0,)
    assert not Path(written).exists() and not Path(other).exists()


def test_hunt_reads_the_case_and_reports_a_bad_query(tmp_path: Path) -> None:
    with CaseStore(tmp_path / "case.duckdb") as store:
        store.rebuild_deduped(force=True)
        # Comments and quoted text are not statements, whatever words they hold.
        allowed = [
            "SELECT 1 AS n -- drop table events",
            "SELECT /* delete, update */ 1 AS n",
            "SELECT 'it''s a drop' AS word, \"n\" FROM (SELECT 1 AS n)",
            "WITH t AS (SELECT 1 AS n) SELECT n FROM t;",
        ]
        for sql in allowed[:2] + allowed[3:]:
            assert run_hunt(store, sql)["rows"] == [[1]]
        assert run_hunt(store, allowed[2])["rows"] == [["it's a drop", 1]]
        # A comment does not hide a statement from the check.
        # A semicolon is refused wherever it is, so a second statement cannot ride in a comment or a string.
        hidden = ("/* x */ DELETE FROM events", "-- x\nDROP TABLE events", "EXPLAIN SELECT 1", "SELECT /* a; b */ 1")
        for sql in hidden:
            with pytest.raises(HuntError):
                run_hunt(store, sql)
        with pytest.raises(HuntError, match="no_such_column"):
            run_hunt(store, "SELECT no_such_column FROM events")
        result = run_hunt(store, "SELECT range AS n, TIMESTAMP '2026-12-07 00:00:00' AS t FROM range(5)", limit=2)
        assert result["truncated"] and result["rows"][0] == [0, "2026-12-07T00:00:00Z"]
        assert len(run_hunt(store, "SELECT * FROM range(500)", limit=0)["rows"]) == 100
        secret = "password=" + "Synth" + "Value9x"
        shown = run_hunt(store, f"SELECT '{secret}' AS v")["rows"][0][0]
        assert "SynthValue9x" not in shown


def test_forbidden_tree_and_inventory(tmp_path: Path) -> None:
    root = tmp_path / "Memory Dumps"
    root.mkdir()
    (root / "host.raw").write_text("nope", encoding="utf-8")
    with pytest.raises(PathRefusal):
        iter_log_files([root])
    parent = tmp_path / "export"
    snapshot = parent / "entra-state"
    snapshot.mkdir(parents=True)
    (snapshot / "users.jsonl").write_text("{}\n", encoding="utf-8")
    (parent / "SigninLogs.jsonl").write_text("{}\n", encoding="utf-8")
    files, skipped, inventory = iter_log_files([parent])
    assert any(path.name == "SigninLogs.jsonl" for path in files)
    assert any(path.name == "users.jsonl" for path in inventory)
    assert not any(path.name == "users.jsonl" for path in files)
    assert not any("users.jsonl" in path for path, _reason in skipped)


def test_data_destination(tmp_path: Path) -> None:
    with pytest.raises(DataDirError):
        assert_destination(tmp_path / "Memory Dumps" / "host")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    visible = repo / "notes"
    visible.mkdir()
    with pytest.raises(DataDirError):
        assert_destination(visible, repo)


def test_server_refuses_public_bind(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    with pytest.raises(RemoteBindError):
        serve(store, "case", "0.0.0.0", 0, allow_remote=False)
    store.close()
