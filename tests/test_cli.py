"""The command line: each command's output, exit status and refusals."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

import huntwright
import huntwright.cli as cli
from huntwright.cli import main
from huntwright.demo import run_demo
from huntwright.store import CaseStore


@pytest.fixture(scope="module")
def cases(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("cli")
    run_demo(root)
    return root


def _run(cases: Path, *args: str) -> int:
    return main(["--case-dir", str(cases), *args])


def test_module_runs_as_a_program() -> None:
    done = subprocess.run(
        [sys.executable, "-m", "huntwright", "--version"], capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0
    assert done.stdout.strip() == f"huntwright {huntwright.__version__}"


def test_hunt_prints_rows_and_reports_a_refused_query(cases: Path, capsys: pytest.CaptureFixture[str]) -> None:
    query = "SELECT min(event_time) AS first, count(*) AS n FROM events_deduped"
    assert _run(cases, "hunt", "--case", "demo", "--query", query, "--limit", "5") == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["columns"] == ["first", "n"] and shown["rows"][0][1] == 516
    for bad in ("DELETE FROM events", "SELECT nothing_here FROM events"):
        assert _run(cases, "hunt", "--case", "demo", "--query", bad) == 1
        assert capsys.readouterr().err.startswith("error: ")
    assert _run(cases, "hunt", "--case", "no-such-case", "--query", "SELECT 1") == 1
    assert "no case named no-such-case" in capsys.readouterr().err


def test_detect_needs_some_rules(cases: Path, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert _run(cases, "detect", "--case", "demo", "--no-default-rules") == 2
    assert "--no-default-rules needs" in capsys.readouterr().err
    empty = tmp_path / "rules"
    empty.mkdir()
    assert _run(cases, "detect", "--case", "demo", "--no-default-rules", "--rules", str(empty)) == 0
    only_native = json.loads(capsys.readouterr().out)
    assert only_native["rules_loaded"] == 0 and only_native["sigma_alerts"] == 0
    assert _run(cases, "detect", "--case", "demo") == 0
    assert json.loads(capsys.readouterr().out)["alerts"] == 11


def test_eval_with_and_without_labels(cases: Path, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert _run(cases, "eval", "--case", "demo") == 0
    plain = json.loads(capsys.readouterr().out)
    assert plain["mode"] == "unlabelled" and plain["alerts"] == 11
    labels = tmp_path / "labels.json"
    labels.write_text(
        json.dumps({"schema": "huntwright.eval.v1", "steps": [{"id": "spray", "technique": "T1110"}]}),
        encoding="utf-8",
    )
    out = tmp_path / "score.json"
    assert _run(cases, "eval", "--case", "demo", "--labels", str(labels), "--output", str(out)) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == json.loads(out.read_text(encoding="utf-8"))
    assert printed["mode"] == "labelled" and printed["technique_recall"] == 1.0
    labels.write_text("{}", encoding="utf-8")
    assert _run(cases, "eval", "--case", "demo", "--labels", str(labels)) == 1
    assert "huntwright.eval.v1" in capsys.readouterr().err


def test_serve_passes_its_options_to_the_server(cases: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict[str, object] = {}

    def fake_serve(store: CaseStore, case: str, host: str, port: int, **options: object) -> None:
        seen.update(case=case, host=host, port=port, rows=store.execute("SELECT count(*) FROM events").fetchone())
        seen.update(options)

    monkeypatch.setattr(cli, "serve", fake_serve)
    token = tmp_path / "token"
    assert _run(cases, "serve", "--case", "demo", "--port", "0", "--allow-remote", "--token-file", str(token)) == 0
    assert seen == {
        "case": "demo",
        "host": "127.0.0.1",
        "port": 0,
        "rows": (516,),
        "allow_remote": True,
        "token_file": token,
        "operators_file": None,
        "tls_cert": None,
        "tls_key": None,
        "case_root": cases,
    }


def test_ingest_refuses_a_forbidden_folder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    forbidden = tmp_path / "Memory Dumps"
    forbidden.mkdir()
    assert main(["--case-dir", str(tmp_path), "ingest", "--case", "c", "--input", str(forbidden)]) == 1
    assert "refusing to read" in capsys.readouterr().err


def test_times_in_json_output_are_written_as_utc() -> None:
    from datetime import UTC, datetime

    assert cli._json_default(datetime(2026, 12, 7, 9, 30, tzinfo=UTC)) == "2026-12-07T09:30:00Z"
    assert cli._json_default(Path("a")) == "a"
