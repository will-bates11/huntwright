from __future__ import annotations

import json
import shutil
import ssl
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPResponse, HTTPSConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from tracewright.store import CaseStore
from tracewright.web import access as access_mod
from tracewright.web.access import (
    Access,
    AccessError,
    bearer_from,
    read_token,
    session_from,
)
from tracewright.web.server import RemoteBindError, _handler_factory, serve, tls_context

TOKEN = "t" * 20 + "Synth" + "Value9x" + "z" * 12


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_short_tokens_are_refused(tmp_path: Path) -> None:
    with pytest.raises(AccessError):
        Access("short", secure_cookie=False)
    path = tmp_path / "token"
    path.write_text("x" * 31, encoding="utf-8")
    with pytest.raises(AccessError):
        read_token(path)
    path.write_text("x" * 20 + " " + "y" * 20, encoding="utf-8")
    with pytest.raises(AccessError):
        read_token(path)
    with pytest.raises(AccessError):
        read_token(tmp_path / "missing")
    path.write_text(TOKEN + "\n", encoding="utf-8")
    assert read_token(path) == TOKEN


def test_sessions_expire_and_are_capped() -> None:
    clock = Clock()
    gate = Access(TOKEN, secure_cookie=False, session_seconds=60, clock=clock)
    assert gate.token_matches(TOKEN)
    assert not gate.token_matches(TOKEN + "x")
    assert not gate.token_matches("")
    first = gate.start()
    assert gate.valid(first)
    assert not gate.valid("not-a-session")
    assert not gate.valid(None)
    clock.now += 61
    assert not gate.valid(first)
    sessions = [gate.start() for _ in range(access_mod.MAX_SESSIONS + 3)]
    assert not gate.valid(sessions[0])
    assert gate.valid(sessions[-1])
    gate.end(sessions[-1])
    assert not gate.valid(sessions[-1])


def test_wrong_tokens_are_throttled_for_a_minute() -> None:
    clock = Clock()
    gate = Access(TOKEN, secure_cookie=False, clock=clock)
    for _ in range(access_mod.FAILURES_PER_MINUTE):
        assert not gate.throttled()
        gate.failed()
    assert gate.throttled()
    clock.now += 61
    assert not gate.throttled()


def test_cookie_is_http_only_and_strict() -> None:
    plain = Access(TOKEN, secure_cookie=False).cookie("abc")
    assert "HttpOnly" in plain and "SameSite=Strict" in plain and "Secure" not in plain
    assert "Secure" in Access(TOKEN, secure_cookie=True).cookie("abc")
    assert "Max-Age=0" in Access(TOKEN, secure_cookie=False).cleared_cookie()


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, None),
        ("", None),
        ("other=1", None),
        ("tw_session=", None),
        ("a=1; tw_session=abc; b=2", "abc"),
        ("tw_session=" + "x" * 9000, None),
    ],
)
def test_session_cookie_is_read_safely(header: str | None, expected: str | None) -> None:
    assert session_from(header) == expected


@pytest.mark.parametrize(
    ("header", "expected"),
    [(None, None), ("Basic abc", None), ("Bearer", None), ("Bearer   ", None), ("bearer abc", "abc")],
)
def test_bearer_header_is_read_safely(header: str | None, expected: str | None) -> None:
    assert bearer_from(header) == expected


@contextmanager
def _running(store: CaseStore, gate: Access | None) -> Iterator[int]:
    handler = _handler_factory(store, "lab", access=gate)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()


def _call(port: int, method: str, path: str, body: bytes = b"", headers: dict[str, str] | None = None) -> HTTPResponse:
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, body=body, headers=headers or {})
    response = conn.getresponse()
    response.read()
    return response


def _login(port: int, token: str, origin: str | None = None) -> HTTPResponse:
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin is not None:
        headers["Origin"] = origin
    return _call(port, "POST", "/login", f"token={token}".encode(), headers)


@pytest.fixture
def store(tmp_path: Path) -> Iterator[CaseStore]:
    case = CaseStore(tmp_path / "case.duckdb")
    case.rebuild_deduped(force=True)
    yield case
    case.close()


def test_remote_ui_needs_sign_in(store: CaseStore) -> None:
    gate = Access(TOKEN, secure_cookie=False)
    with _running(store, gate) as port:
        page = _call(port, "GET", "/")
        assert page.status == 303
        assert page.getheader("Location") == "/login"
        assert _call(port, "GET", "/app.js").status == 303
        assert _call(port, "GET", "/api/summary").status == 401
        assert _call(port, "GET", "/api/alerts").status == 401
        assert _call(port, "GET", "/style.css").status == 200
        assert _call(port, "GET", "/login").status == 200
        hunt = {"X-Tracewright-Client": "local", "Content-Type": "application/json"}
        assert _call(port, "POST", "/api/hunt", b'{"sql":"SELECT 1"}', hunt).status == 401

        assert _login(port, "wrong" * 10).status == 401
        assert _login(port, TOKEN, origin="http://attacker.example.test").status == 403
        signed = _login(port, TOKEN, origin=f"http://127.0.0.1:{port}")
        assert signed.status == 303
        cookie = signed.getheader("Set-Cookie") or ""
        assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
        session = {"Cookie": cookie.split(";")[0]}

        summary = HTTPConnection("127.0.0.1", port, timeout=5)
        summary.request("GET", "/api/summary", headers=session)
        answer = summary.getresponse()
        assert answer.status == 200
        assert json.loads(answer.read())["sign_in"] is True
        assert _call(port, "GET", "/", headers=session).status == 200
        # The client header still guards writes for a signed-in browser.
        assert _call(port, "POST", "/api/hunt", b'{"sql":"SELECT 1"}', session).status == 403
        assert _call(port, "POST", "/api/hunt", b'{"sql":"SELECT 1"}', {**session, **hunt}).status == 200
        assert _call(port, "GET", "/api/summary", headers={"Authorization": f"Bearer {TOKEN}"}).status == 200

        out = _call(port, "POST", "/logout", headers={**session, "X-Tracewright-Client": "local"})
        assert out.status == 200
        assert "Max-Age=0" in (out.getheader("Set-Cookie") or "")
        assert _call(port, "GET", "/api/summary", headers=session).status == 401


def test_sign_in_is_throttled_and_bounded(store: CaseStore) -> None:
    gate = Access(TOKEN, secure_cookie=False)
    with _running(store, gate) as port:
        big = b"token=" + b"x" * 5000
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        assert _call(port, "POST", "/login", big, form).status == 400
        assert _call(port, "POST", "/login", b"a=1&b=2&c=3&d=4&e=5&f=6", form).status == 401
        for _ in range(access_mod.FAILURES_PER_MINUTE):
            _login(port, "wrong" * 10)
        assert _login(port, TOKEN).status == 429
        assert _call(port, "GET", "/api/summary", headers={"Authorization": f"Bearer {TOKEN}"}).status == 401


def test_loopback_ui_needs_no_sign_in(store: CaseStore) -> None:
    with _running(store, None) as port:
        assert _call(port, "GET", "/").status == 200
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/api/summary")
        assert json.loads(conn.getresponse().read())["sign_in"] is False


def test_serve_refuses_unsafe_or_broken_settings(store: CaseStore, tmp_path: Path) -> None:
    with pytest.raises(RemoteBindError):
        serve(store, "lab", "192.0.2.10", 0)
    with pytest.raises(RemoteBindError):
        serve(store, "lab", "192.0.2.10", 0, allow_remote=True, tls_cert=tmp_path / "cert.pem")
    short = tmp_path / "token"
    short.write_text("abc", encoding="utf-8")
    with pytest.raises(RemoteBindError):
        serve(store, "lab", "192.0.2.10", 0, allow_remote=True, token_file=short)
    with pytest.raises(RemoteBindError):
        tls_context(tmp_path / "missing.pem", tmp_path / "missing.key")


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl program to make a test certificate")
def test_tls_context_serves_https(store: CaseStore, tmp_path: Path) -> None:
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip
    context = tls_context(cert, key)
    handler = _handler_factory(store, "lab", access=Access(TOKEN, secure_cookie=True), tls=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        client = ssl.create_default_context(cafile=str(cert))
        client.check_hostname = False
        conn = HTTPSConnection("127.0.0.1", int(httpd.server_address[1]), context=client, timeout=5)
        conn.request(
            "POST", "/login", body=f"token={TOKEN}", headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        answer = conn.getresponse()
        assert answer.status == 303
        assert "Secure" in (answer.getheader("Set-Cookie") or "")
    finally:
        httpd.shutdown()
        httpd.server_close()
