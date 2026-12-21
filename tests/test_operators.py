"""Named operators: their own tokens, roles, removal, and who triaged what (ADR 0007)."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import duckdb
import pytest

from huntwright.cli import main
from huntwright.demo import run_demo
from huntwright.report import alert_by_id, build_report
from huntwright.store import CaseStore
from huntwright.triage import (
    HISTORY_PER_ALERT,
    TriageError,
    add_note,
    history_for,
    notes_for,
    set_status,
    stale_count,
)
from huntwright.web import access as access_mod
from huntwright.web.access import (
    UNNAMED,
    Access,
    AccessError,
    Operator,
    Operators,
    new_token,
    parse_operators,
    token_digest,
)
from huntwright.web.server import RemoteBindError, _handler_factory, serve

ALICE, BOB, VIC = new_token(), new_token(), new_token()
CLIENT = {"X-Huntwright-Client": "local", "Content-Type": "application/json"}


def _entry(name: str, role: str, token: str) -> str:
    return f'  - name: {name}\n    role: {role}\n    token_sha256: "{token_digest(token)}"\n'


def _write(path: Path, *entries: str) -> Path:
    path.write_text("operators:\n" + "".join(entries), encoding="utf-8")
    # A rewrite within the clock's resolution would look unchanged; real edits are seconds apart.
    stamp = path.stat().st_mtime_ns + _write.calls * 1_000_000_000
    _write.calls += 1
    os.utime(path, ns=(stamp, stamp))
    return path


_write.calls = 1  # type: ignore[attr-defined]


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def people(tmp_path: Path) -> Path:
    return _write(
        tmp_path / "operators.yml",
        _entry("alice", "analyst", ALICE),
        _entry("bob", "analyst", BOB),
        _entry("vic", "viewer", VIC),
    )


@pytest.fixture(scope="module")
def demo_case(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("operators-demo")
    run_demo(root, "demo")
    return root


@pytest.fixture
def store(tmp_path: Path, demo_case: Path) -> Iterator[CaseStore]:
    import shutil

    shutil.copytree(demo_case / "demo", tmp_path / "demo")
    case = CaseStore(tmp_path / "demo" / "case.duckdb")
    case.rebuild_deduped(force=True)
    yield case
    case.close()


def _alert(store: CaseStore) -> str:
    row = store.execute("SELECT alert_id FROM alerts ORDER BY alert_id LIMIT 1").fetchone()
    assert row is not None
    return str(row[0])


@contextmanager
def _running(store: CaseStore, gate: Access | None) -> Iterator[int]:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(store, "demo", access=gate))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()


def _call(
    port: int, method: str, path: str, body: Any = None, headers: dict[str, str] | None = None
) -> tuple[int, Any, str]:
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    raw = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else b"")
    conn.request(method, path, body=raw, headers=headers or {})
    response = conn.getresponse()
    data = response.read()
    try:
        parsed = json.loads(data)
    except ValueError:
        parsed = None
    return response.status, parsed, response.getheader("Set-Cookie") or ""


def _sign_in(port: int, token: str) -> dict[str, str]:
    status, _body, cookie = _call(
        port, "POST", "/login", f"token={token}".encode(), {"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert status == 303
    return {"Cookie": cookie.split(";")[0]}


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# The operators file


def test_an_operators_file_is_read_strictly() -> None:
    good = ("operators:\n" + _entry("alice", "analyst", ALICE) + _entry("v.one@lab-1", "viewer", VIC)).encode()
    found = parse_operators(good)
    assert sorted((op.name, op.role) for op in found.values()) == [("alice", "analyst"), ("v.one@lab-1", "viewer")]
    assert found[bytes.fromhex(token_digest(ALICE))] == Operator("alice", "analyst")

    digest = token_digest(ALICE)
    bad = [
        b"operators: [",
        b"\xff\xfe",
        b"- name: alice\n",
        b"operators: []\n",
        b"operators:\n  - alice\n",
        b"operators: {}\nextra: 1\n",
        f'operators:\n  - name: alice\n    role: analyst\n    token_sha256: "{digest}"\n    admin: true\n'.encode(),
        f'operators:\n  - name: alice\n    token_sha256: "{digest}"\n'.encode(),
        f'operators:\n  - name: "al ice"\n    role: analyst\n    token_sha256: "{digest}"\n'.encode(),
        f'operators:\n  - name: ""\n    role: analyst\n    token_sha256: "{digest}"\n'.encode(),
        f'operators:\n  - name: {"a" * 65}\n    role: analyst\n    token_sha256: "{digest}"\n'.encode(),
        f'operators:\n  - name: 7\n    role: analyst\n    token_sha256: "{digest}"\n'.encode(),
        f'operators:\n  - name: alice\n    role: admin\n    token_sha256: "{digest}"\n'.encode(),
        b'operators:\n  - name: alice\n    role: analyst\n    token_sha256: "abc"\n',
        # The token itself where its digest belongs.
        f'operators:\n  - name: alice\n    role: analyst\n    token_sha256: "{ALICE}"\n'.encode(),
        ("operators:\n" + _entry("alice", "analyst", ALICE) + _entry("Alice", "viewer", BOB)).encode(),
        ("operators:\n" + _entry("alice", "analyst", ALICE) + _entry("bob", "viewer", ALICE)).encode(),
        ("operators:\n" + "".join(_entry(f"u{n}", "viewer", f"{n}") for n in range(501))).encode(),
        b"#" * (access_mod.MAX_OPERATORS_FILE + 1),
    ]
    for raw in bad:
        with pytest.raises(AccessError):
            parse_operators(raw)


def test_error_messages_do_not_repeat_the_file(tmp_path: Path) -> None:
    secret = "Synth" + "Value9x"
    raw = f"operators:\n  - name: alice\n    role: analyst\n    token_sha256: {secret}\n".encode()
    with pytest.raises(AccessError) as caught:
        parse_operators(raw)
    assert secret not in str(caught.value)


def test_access_takes_one_token_or_an_operators_file(people: Path, tmp_path: Path) -> None:
    with pytest.raises(AccessError):
        Access(secure_cookie=False)
    with pytest.raises(AccessError):
        Access(ALICE, operators=Operators(people), secure_cookie=False)
    with pytest.raises(AccessError):
        Operators(tmp_path / "missing.yml")
    shared = Access(ALICE, secure_cookie=False)
    assert shared.operator_for(ALICE) == UNNAMED and shared.operator_for(BOB) is None
    assert shared.who(shared.start()) == UNNAMED


def test_each_operator_has_their_own_token_and_session(people: Path) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    assert gate.operator_for(ALICE) == Operator("alice", "analyst")
    assert gate.operator_for(VIC) == Operator("vic", "viewer")
    assert gate.operator_for(new_token()) is None
    assert gate.operator_for("") is None
    assert not gate.token_matches(token_digest(ALICE))
    session = gate.start(Operator("bob", "analyst"))
    assert gate.who(session) == Operator("bob", "analyst")
    assert gate.who("nobody") is None and gate.who(None) is None


def test_removing_an_operator_ends_only_their_access(people: Path) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    alice, bob = gate.start(Operator("alice", "analyst")), gate.start(Operator("bob", "analyst"))
    _write(people, _entry("alice", "viewer", ALICE), _entry("vic", "viewer", VIC))
    assert gate.who(bob) is None and gate.operator_for(BOB) is None
    # Alice stays signed in, and her changed role applies to the session she already has.
    assert gate.who(alice) == Operator("alice", "viewer")
    assert gate.operator_for(ALICE) == Operator("alice", "viewer")


def test_a_broken_or_missing_file_lets_nobody_in(people: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    session = gate.start(Operator("alice", "analyst"))
    people.write_text("operators: [", encoding="utf-8")
    assert gate.who(session) is None and gate.operator_for(ALICE) is None
    assert "nobody can sign in" in capsys.readouterr().err
    # Said once for each change to the file, not on every request.
    assert gate.operator_for(ALICE) is None
    assert capsys.readouterr().err == ""
    people.unlink()
    assert gate.operator_for(ALICE) is None
    assert "cannot read the operators file" in capsys.readouterr().err
    _write(people, _entry("alice", "analyst", ALICE))
    assert gate.who(session) == Operator("alice", "analyst")


def test_wrong_tokens_are_counted_for_each_sender() -> None:
    clock = Clock()
    gate = Access(ALICE, secure_cookie=False, clock=clock)
    for _ in range(access_mod.FAILURES_PER_MINUTE):
        gate.failed("198.51.100.7")
    assert gate.throttled("198.51.100.7")
    assert not gate.throttled("198.51.100.8") and not gate.throttled()
    clock.now += 61
    assert not gate.throttled("198.51.100.7")

    # Many senders a few at a time still reach a limit, for everyone.
    for number in range(access_mod.ALL_FAILURES_PER_MINUTE):
        gate.failed(f"203.0.113.{number % 250}")
    assert gate.throttled("198.51.100.8")
    clock.now += 61
    assert not gate.throttled("198.51.100.8")


def test_the_senders_kept_apart_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(access_mod, "MAX_TRACKED_SENDERS", 3)
    monkeypatch.setattr(access_mod, "ALL_FAILURES_PER_MINUTE", 10_000)
    gate = Access(ALICE, secure_cookie=False, clock=Clock())
    for number in range(40):
        gate.failed(f"203.0.113.{number}")
    assert len(gate._failures) <= 4
    # Senders past the bound share one count.
    assert gate.throttled("")


# The server


def test_two_operators_sign_in_and_one_is_removed(store: CaseStore, people: Path) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    with _running(store, gate) as port:
        alice, bob = _sign_in(port, ALICE), _sign_in(port, BOB)
        status, summary, _ = _call(port, "GET", "/api/summary", headers=alice)
        assert status == 200 and summary["operator"] == "alice" and summary["can_write"] is True
        assert _call(port, "GET", "/api/summary", headers=bob)[1]["operator"] == "bob"
        assert _call(port, "GET", "/api/summary", headers=_bearer(BOB))[1]["operator"] == "bob"

        _write(people, _entry("alice", "analyst", ALICE), _entry("vic", "viewer", VIC))
        assert _call(port, "GET", "/api/summary", headers=bob)[0] == 401
        assert _call(port, "GET", "/api/summary", headers=_bearer(BOB))[0] == 401
        status, _body, _cookie = _call(
            port, "POST", "/login", f"token={BOB}".encode(), {"Content-Type": "application/x-www-form-urlencoded"}
        )
        assert status == 401
        body = {"alert_id": _alert(store), "status": "benign"}
        assert _call(port, "POST", "/api/triage", body, {**bob, **CLIENT})[0] == 401
        assert _call(port, "GET", "/api/summary", headers=alice)[0] == 200


def test_triage_records_the_signed_in_operator(store: CaseStore, people: Path) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    alert = _alert(store)
    with _running(store, gate) as port:
        alice, bob = {**_sign_in(port, ALICE), **CLIENT}, {**_bearer(BOB), **CLIENT}
        status, saved, _ = _call(port, "POST", "/api/triage", {"alert_id": alert, "status": "investigating"}, alice)
        assert status == 200 and saved["updated_by"] == "alice"
        # A name in the request is not who made the change.
        claim = {"alert_id": alert, "status": "false_positive", "author": "alice", "updated_by": "alice"}
        assert _call(port, "POST", "/api/triage", claim, bob)[1]["updated_by"] == "bob"
        note = {"alert_id": alert, "text": "Checked with the owner.", "author": "alice"}
        assert _call(port, "POST", "/api/notes", note, bob)[1]["author"] == "bob"

        _status, shown, _ = _call(port, "GET", f"/api/alerts/{alert}", headers=alice)
        assert (shown["status"], shown["status_by"]) == ("false_positive", "bob")
        assert shown["status_at"]
        assert [(item["status"], item["author"]) for item in shown["history"]] == [
            ("investigating", "alice"),
            ("false_positive", "bob"),
        ]
        assert [(item["text"], item["author"]) for item in shown["notes"]] == [("Checked with the owner.", "bob")]
        listed = _call(port, "GET", "/api/alerts?status=false_positive", headers=alice)[1]["alerts"]
        assert [item["status_by"] for item in listed] == ["bob"]


def test_a_viewer_can_read_and_change_nothing(store: CaseStore, people: Path) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    alert = _alert(store)
    with _running(store, gate) as port:
        for vic in ({**_sign_in(port, VIC), **CLIENT}, {**_bearer(VIC), **CLIENT}):
            status, summary, _ = _call(port, "GET", "/api/summary", headers=vic)
            assert status == 200 and (summary["operator"], summary["can_write"]) == ("vic", False)
            assert _call(port, "GET", "/api/alerts", headers=vic)[0] == 200
            assert _call(port, "GET", f"/api/alerts/{alert}", headers=vic)[0] == 200
            assert _call(port, "GET", "/api/chains", headers=vic)[0] == 200
            assert _call(port, "POST", "/api/case", {"case": "demo"}, vic)[0] == 200
            refused = [
                ("/api/triage", {"alert_id": alert, "status": "benign"}),
                ("/api/notes", {"alert_id": alert, "text": "hello"}),
                ("/api/hunt", {"sql": "SELECT 1"}),
            ]
            for path, body in refused:
                status, answer, _ = _call(port, "POST", path, body, vic)
                assert (status, answer) == (403, {"error": "this account can only view"})
        assert _call(port, "POST", "/logout", headers={**_sign_in(port, VIC), **CLIENT})[0] == 200
    assert history_for(store, alert) == [] and notes_for(store, alert) == []


def test_wrong_tokens_from_the_network_are_throttled(store: CaseStore, people: Path) -> None:
    gate = Access(operators=Operators(people), secure_cookie=False)
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    with _running(store, gate) as port:
        assert _call(port, "GET", "/api/summary", headers=_bearer(new_token()))[0] == 401
        for _ in range(access_mod.FAILURES_PER_MINUTE - 1):
            assert _call(port, "POST", "/login", f"token={new_token()}".encode(), form)[0] == 401
        assert _call(port, "POST", "/login", f"token={ALICE}".encode(), form)[0] == 429
        assert _call(port, "GET", "/api/summary", headers=_bearer(ALICE))[0] == 401
        # Counted against the address that sent them, not against everyone.
        assert not gate.throttled("198.51.100.9")


def test_serve_checks_the_operators_file_first(store: CaseStore, people: Path, tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text(ALICE, encoding="utf-8")
    with pytest.raises(RemoteBindError, match="cannot be used together"):
        serve(store, "demo", "127.0.0.1", 0, operators_file=people, token_file=token)
    with pytest.raises(RemoteBindError, match="cannot read the operators file"):
        serve(store, "demo", "127.0.0.1", 0, operators_file=tmp_path / "missing.yml")
    people.write_text("operators: []\n", encoding="utf-8")
    with pytest.raises(RemoteBindError, match="names nobody"):
        serve(store, "demo", "127.0.0.1", 0, operators_file=people)


def test_an_operators_file_asks_for_sign_in_on_loopback(
    store: CaseStore, people: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    class Stop(Exception):
        pass

    def fake_factory(_store: CaseStore, _case: str, **options: Any) -> None:
        seen.update(options)
        raise Stop

    monkeypatch.setattr("huntwright.web.server._handler_factory", fake_factory)
    with pytest.raises(Stop):
        serve(store, "demo", "127.0.0.1", 0, operators_file=people)
    assert isinstance(seen["access"], Access)
    assert seen["access"].operator_for(VIC) == Operator("vic", "viewer")
    with pytest.raises(Stop):
        serve(store, "demo", "127.0.0.1", 0)
    assert seen["access"] is None


# Storage and the command line


def test_status_changes_and_notes_keep_their_author(store: CaseStore) -> None:
    alert = _alert(store)
    assert set_status(store, alert, "investigating")["updated_by"] == ""
    assert set_status(store, alert, "escalated", "  dana  ")["updated_by"] == "dana"
    assert add_note(store, alert, "first")["author"] == ""
    assert add_note(store, alert, "second", "eli\x00\n")["author"] == "eli"
    assert [(item["status"], item["author"]) for item in history_for(store, alert)] == [
        ("investigating", ""),
        ("escalated", "dana"),
    ]
    assert all(item["changed_at"] for item in history_for(store, alert))
    # Notes made in the same second have no order between them.
    assert sorted(item["author"] for item in notes_for(store, alert)) == ["", "eli"]
    with pytest.raises(TriageError):
        set_status(store, alert, "benign", "x" * 65)
    with pytest.raises(TriageError):
        add_note(store, alert, "third", "x" * 65)
    assert len(history_for(store, alert)) == 2

    shown = alert_by_id(store, alert, evidence=False)
    assert shown is not None and (shown["status"], shown["status_by"]) == ("escalated", "dana")
    report = build_report(store, full=True)
    (item,) = [found for found in report["alert_list"] if found["alert_id"] == alert]
    assert item["status_by"] == "dana" and item["status_at"]
    untouched = [found for found in report["alert_list"] if found["alert_id"] != alert]
    assert all(found["status_by"] == "" and found["status_at"] == "" for found in untouched)


def test_status_history_is_bounded_and_counted_as_stale(store: CaseStore, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("huntwright.triage.HISTORY_PER_ALERT", 3)
    assert HISTORY_PER_ALERT == 500
    alert = _alert(store)
    for status in ("investigating", "escalated", "benign", "resolved", "new"):
        set_status(store, alert, status, "dana")
    assert [item["status"] for item in history_for(store, alert)] == ["benign", "resolved", "new"]
    store.execute("DELETE FROM alerts WHERE alert_id = ?", [alert])
    assert stale_count(store) == 1


def test_a_case_from_before_authors_were_recorded_still_opens(tmp_path: Path) -> None:
    path = tmp_path / "case.duckdb"
    with CaseStore(path) as made:
        made.execute("DROP TABLE alert_triage_log")
        made.execute("DROP TABLE alert_triage")
        made.execute("DROP TABLE alert_notes")
        made.execute("CREATE TABLE alert_triage (alert_id VARCHAR PRIMARY KEY, status VARCHAR, updated_at TIMESTAMP)")
        made.execute(
            "CREATE TABLE alert_notes "
            "(note_id VARCHAR PRIMARY KEY, alert_id VARCHAR, created_at TIMESTAMP, text VARCHAR)"
        )
        made.execute(
            "INSERT INTO alerts (alert_id, analytic_id, title, severity) VALUES ('a1', 'HW-X-001', 'Old alert', 'low')"
        )
        made.execute("INSERT INTO alert_triage VALUES ('a1', 'benign', TIMESTAMP '2026-12-01 10:00:00')")
        made.execute("INSERT INTO alert_notes VALUES ('n1', 'a1', TIMESTAMP '2026-12-01 10:00:00', 'kept')")
    with CaseStore(path) as store:
        shown = alert_by_id(store, "a1", evidence=False)
        assert shown is not None
        assert (shown["status"], shown["status_by"], shown["status_at"]) == ("benign", "", "2026-12-01T10:00:00Z")
        assert notes_for(store, "a1") == [
            {"note_id": "n1", "created_at": "2026-12-01T10:00:00Z", "text": "kept", "author": ""}
        ]
        assert history_for(store, "a1") == []
        assert set_status(store, "a1", "resolved", "dana")["updated_by"] == "dana"
    with duckdb.connect(str(path), read_only=True) as con:
        assert con.execute("SELECT status, updated_by FROM alert_triage").fetchall() == [("resolved", "dana")]


def test_the_operator_command_makes_an_entry_serve_accepts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--case-dir", str(tmp_path), "operator", "--name", "dana", "--role", "viewer"]) == 0
    out = capsys.readouterr().out
    lines = out.splitlines()
    token = lines[1]
    assert len(token) >= access_mod.MIN_TOKEN_LENGTH
    entry = out[out.index("  - name:") :]
    found = parse_operators(("operators:\n" + entry).encode())
    assert found == {bytes.fromhex(token_digest(token)): Operator("dana", "viewer")}
    # The token is printed once and is not in the entry.
    assert out.count(token) == 1 and token not in entry

    assert main(["--case-dir", str(tmp_path), "operator", "--name", "eli"]) == 0
    assert "role: analyst" in capsys.readouterr().out
    assert main(["--case-dir", str(tmp_path), "operator", "--name", "not a name"]) == 1
    captured = capsys.readouterr()
    assert "a name is 1 to 64" in captured.err and captured.out == ""


def test_the_triage_command_records_an_author(
    tmp_path: Path, demo_case: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import shutil

    shutil.copytree(demo_case / "demo", tmp_path / "demo")
    with CaseStore(tmp_path / "demo" / "case.duckdb") as store:
        alert = _alert(store)
    base = ["--case-dir", str(tmp_path), "triage", "--case", "demo", "--alert", alert]
    assert main([*base, "--status", "escalated", "--note", "Paged the owner.", "--author", "dana"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert (shown["status"], shown["status_by"]) == ("escalated", "dana")
    assert shown["notes"][0]["author"] == "dana"
    assert [(item["status"], item["author"]) for item in shown["history"]] == [("escalated", "dana")]
    assert main([*base, "--status", "benign", "--author", "x" * 65]) == 1
    assert "author name" in capsys.readouterr().err
    with CaseStore(tmp_path / "demo" / "case.duckdb") as store:
        assert len(history_for(store, alert)) == 1
