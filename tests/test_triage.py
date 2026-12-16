"""Operator triage: alert status, notes, the case list and their UI and CLI routes."""

from __future__ import annotations

import json
import shutil
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

import duckdb
import pytest

from tracewright.cli import main
from tracewright.demo import run_demo
from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.report import build_report, list_alerts
from tracewright.store import CaseStore
from tracewright.triage import (
    NOTE_LIMIT,
    NOTES_PER_ALERT,
    TriageError,
    add_note,
    list_cases,
    notes_for,
    set_status,
    stale_count,
    status_counts,
)
from tracewright.web.access import Access
from tracewright.web.server import Current, _handler_factory

SECRET = "Synth" + "Value9x"
TOKEN = "t" * 20 + SECRET + "z" * 12
JSON_HEADERS = {"X-Tracewright-Client": "local", "Content-Type": "application/json"}


@pytest.fixture(scope="module")
def demo_case(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return run_demo(tmp_path_factory.mktemp("demo")).case_path


@pytest.fixture
def cases(tmp_path: Path, demo_case: Path) -> Path:
    """A case folder holding two copies of the demo case, named alpha and beta."""
    root = tmp_path / "cases"
    for name in ("alpha", "beta"):
        (root / name).mkdir(parents=True)
        shutil.copy(demo_case, root / name / "case.duckdb")
    return root


def _first_alert(store: CaseStore) -> str:
    row = store.execute("SELECT alert_id FROM alerts ORDER BY alert_id LIMIT 1").fetchone()
    assert row is not None
    return str(row[0])


def test_status_and_notes_are_checked(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        with pytest.raises(TriageError):
            set_status(store, alert, "closed")
        with pytest.raises(TriageError):
            set_status(store, "no-such-alert", "resolved")
        with pytest.raises(TriageError):
            set_status(store, "x" * 300, "resolved")
        with pytest.raises(TriageError):
            add_note(store, "no-such-alert", "looked at it")
        for empty in ("", "   ", "\x00\x1b"):
            with pytest.raises(TriageError):
                add_note(store, alert, empty)
        with pytest.raises(TriageError):
            add_note(store, alert, "a" * (NOTE_LIMIT + 1))
        assert set_status(store, alert, "investigating")["status"] == "investigating"
        assert set_status(store, alert, "false_positive")["status"] == "false_positive"
        saved = add_note(store, alert, f"line one\x1b[31m\nfound password={SECRET} on the host\x07")
        assert SECRET not in saved["text"]
        assert "\x1b" not in saved["text"] and "\x07" not in saved["text"]
        assert saved["text"].startswith("line one[31m\nfound password=")
        assert [note["text"] for note in notes_for(store, alert)] == [saved["text"]]
        stored = store.execute("SELECT text FROM alert_notes").fetchall()
        assert all(SECRET not in row[0] for row in stored)
        counts = status_counts(store)
        assert counts["false_positive"] == 1
        assert sum(counts.values()) == store.execute("SELECT count(*) FROM alerts").fetchone()[0]  # type: ignore[index]


def test_an_alert_holds_a_bounded_number_of_notes(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        for number in range(NOTES_PER_ALERT):
            add_note(store, alert, f"note {number}")
        with pytest.raises(TriageError):
            add_note(store, alert, "one too many")


def test_triage_survives_detect_and_reports_removed_alerts(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        set_status(store, alert, "escalated")
        add_note(store, alert, "handed to the identity team")
        run_detections(store, packaged_rules_dir())
        # Detect clears and rewrites alerts; the same alert gets the same id again.
        assert store.execute("SELECT count(*) FROM alerts WHERE alert_id = ?", [alert]).fetchone() == (1,)
        assert status_counts(store)["escalated"] == 1
        assert len(notes_for(store, alert)) == 1
        assert stale_count(store) == 0
        store.execute("DELETE FROM alerts WHERE alert_id = ?", [alert])
        # The operator's rows are kept and counted, not deleted.
        assert stale_count(store) == 1
        assert status_counts(store)["escalated"] == 0
        assert len(notes_for(store, alert)) == 1


def test_alert_list_filters_by_status(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        everything, total = list_alerts(store, limit=100, offset=0)
        assert total == len(everything) and total > 1
        assert {item["status"] for item in everything} == {"new"}
        set_status(store, alert, "resolved")
        resolved, resolved_total = list_alerts(store, limit=100, offset=0, status="resolved")
        assert resolved_total == 1 and resolved[0]["alert_id"] == alert
        opened, open_total = list_alerts(store, limit=100, offset=0, status="open")
        assert open_total == total - 1
        assert alert not in {item["alert_id"] for item in opened}
        with pytest.raises(ValueError):
            list_alerts(store, limit=10, offset=0, status="closed")
        report = build_report(store)
        assert {item["alert_id"]: item["status"] for item in report["alert_list"]}[alert] == "resolved"


def test_case_list_counts_open_alerts(cases: Path) -> None:
    (cases / "empty-dir").mkdir()
    (cases / ".hidden").mkdir()
    shutil.copy(cases / "alpha" / "case.duckdb", cases / ".hidden" / "case.duckdb")
    # A case written before triage existed has no triage table.
    old = cases / "old"
    old.mkdir()
    con = duckdb.connect(str(old / "case.duckdb"))
    con.execute("CREATE TABLE alerts (alert_id VARCHAR)")
    con.execute("INSERT INTO alerts VALUES ('a1'), ('a2')")
    con.close()
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        set_status(store, _first_alert(store), "benign")
        listed = {item["case"]: item for item in list_cases(cases, "alpha", store)}
    assert set(listed) == {"alpha", "beta", "old"}
    assert listed["alpha"]["current"] and not listed["beta"]["current"]
    assert listed["alpha"]["open_alerts"] == listed["alpha"]["alerts"] - 1
    assert listed["beta"]["open_alerts"] == listed["beta"]["alerts"] == listed["alpha"]["alerts"]
    assert listed["old"]["alerts"] == 2 and listed["old"]["open_alerts"] == 2
    # Listing opened the other cases read-only and left them unchanged.
    con = duckdb.connect(str(old / "case.duckdb"), read_only=True)
    assert [row[0] for row in con.execute("SHOW TABLES").fetchall()] == ["alerts"]
    con.close()
    assert list_cases(cases / "missing") == []


@contextmanager
def _server(store: CaseStore, case: str, root: Path | None, access: Access | None = None) -> Iterator[int]:
    current = Current(store, case, root)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(store, case, access=access, current=current))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()
        current.close()


def _call(port: int, method: str, path: str, body: object = None, headers: dict[str, str] | None = None):
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    raw = body if isinstance(body, bytes) else (b"" if body is None else json.dumps(body).encode())
    conn.request(method, path, body=raw if method == "POST" else None, headers=headers or {})
    response = conn.getresponse()
    data = response.read()
    conn.close()
    try:
        return response.status, json.loads(data)
    except json.JSONDecodeError:
        return response.status, data


def test_ui_sets_status_adds_notes_and_filters(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        with _server(store, "alpha", None) as port:
            status, body = _call(port, "POST", "/api/triage", {"alert_id": alert, "status": "escalated"})
            assert status == 403
            status, body = _call(port, "POST", "/api/triage", {"alert_id": alert, "status": "escalated"}, JSON_HEADERS)
            assert status == 200 and body["status"] == "escalated"
            for bad in ({"alert_id": alert, "status": "closed"}, {"alert_id": alert}, {"alert_id": 7, "status": "new"}):
                assert _call(port, "POST", "/api/triage", bad, JSON_HEADERS)[0] == 400
            assert _call(port, "POST", "/api/triage", [alert, "new"], JSON_HEADERS)[0] == 400
            assert _call(port, "POST", "/api/notes", b"\xff\xfe", JSON_HEADERS)[0] == 400
            status, body = _call(
                port, "POST", "/api/notes", {"alert_id": alert, "text": f"password={SECRET}"}, JSON_HEADERS
            )
            assert status == 200 and SECRET not in body["text"]
            status, detail = _call(port, "GET", f"/api/alerts/{alert}")
            assert status == 200 and detail["status"] == "escalated"
            assert [note["note_id"] for note in detail["notes"]] == [body["note_id"]]
            status, listed = _call(port, "GET", "/api/alerts?status=escalated")
            assert status == 200 and [item["alert_id"] for item in listed["alerts"]] == [alert]
            assert _call(port, "GET", "/api/alerts?status=closed")[0] == 400
            status, summary = _call(port, "GET", "/api/summary")
            assert summary["triage"]["escalated"] == 1 and summary["stale_triage"] == 0
            assert summary["can_switch"] is False
            assert _call(port, "GET", "/api/cases")[1]["cases"] == []
            assert _call(port, "POST", "/api/case", {"case": "beta"}, JSON_HEADERS)[0] == 400


def test_ui_switches_between_cases(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        with _server(store, "alpha", cases) as port:
            status, listed = _call(port, "GET", "/api/cases")
            assert status == 200 and [item["case"] for item in listed["cases"]] == ["alpha", "beta"]
            for bad in ("missing", "../alpha", "", 5):
                status, body = _call(port, "POST", "/api/case", {"case": bad}, JSON_HEADERS)
                assert status == 400
                assert str(cases) not in json.dumps(body)
            assert _call(port, "POST", "/api/case", {"case": "beta"}, JSON_HEADERS) == (200, {"case": "beta"})
            assert _call(port, "GET", "/api/summary")[1]["case"] == "beta"
            assert _call(port, "POST", "/api/triage", {"alert_id": alert, "status": "benign"}, JSON_HEADERS)[0] == 200
            assert _call(port, "POST", "/api/case", {"case": "alpha"}, JSON_HEADERS)[0] == 200
            summary = _call(port, "GET", "/api/summary")[1]
            # The status went to beta, the case shown when it was set.
            assert summary["case"] == "alpha" and summary["triage"]["benign"] == 0
        assert status_counts(store)["benign"] == 0
    with CaseStore(cases / "beta" / "case.duckdb") as beta:
        assert status_counts(beta)["benign"] == 1


def test_triage_needs_sign_in_on_a_remote_server(cases: Path) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
        gate = Access(TOKEN, secure_cookie=False)
        with _server(store, "alpha", cases, access=gate) as port:
            payload = {"alert_id": alert, "status": "resolved"}
            assert _call(port, "POST", "/api/triage", payload, JSON_HEADERS)[0] == 401
            assert _call(port, "POST", "/api/case", {"case": "beta"}, JSON_HEADERS)[0] == 401
            assert _call(port, "GET", "/api/cases")[0] == 401
            signed = {**JSON_HEADERS, "Authorization": f"Bearer {TOKEN}"}
            assert _call(port, "POST", "/api/triage", payload, signed)[0] == 200
        assert status_counts(store)["resolved"] == 1


def test_cli_lists_cases_and_triages(cases: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with CaseStore(cases / "alpha" / "case.duckdb") as store:
        alert = _first_alert(store)
    assert main(["--case-dir", str(cases), "cases"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [item["case"] for item in listed["cases"]] == ["alpha", "beta"]
    args = ["--case-dir", str(cases), "triage", "--case", "alpha", "--alert", alert]
    assert main([*args, "--status", "investigating", "--note", f"checked with ops, secret={SECRET}"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["status"] == "investigating"
    assert len(shown["notes"]) == 1 and SECRET not in shown["notes"][0]["text"]
    # A bad note is refused before the status changes.
    assert main([*args, "--status", "resolved", "--note", "  "]) == 1
    assert "note" in capsys.readouterr().err
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "investigating"
    assert main(["--case-dir", str(cases), "triage", "--case", "alpha", "--alert", "no-such-alert"]) == 1
    assert "no alert" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main([*args, "--status", "closed"])


def test_case_list_survives_a_file_it_cannot_open(cases: Path) -> None:
    broken = cases / "broken"
    broken.mkdir()
    (broken / "case.duckdb").write_bytes(b"not a database")
    listed = {item["case"]: item for item in list_cases(cases)}
    assert listed["broken"]["unavailable"] is True
    assert listed["alpha"]["alerts"] > 0
