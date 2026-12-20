"""The web UI's API on a real case, and how the server starts."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from huntwright.demo import run_demo
from huntwright.store import CaseStore
from huntwright.web import server as web
from huntwright.web.server import RemoteBindError, _handler_factory, _page_args, serve

LOCAL = {"X-Huntwright-Client": "local", "Content-Type": "application/json"}


@pytest.fixture(scope="module")
def port(tmp_path_factory: pytest.TempPathFactory) -> Iterator[int]:
    store = CaseStore(run_demo(tmp_path_factory.mktemp("api")).case_path)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _handler_factory(store, "demo"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield int(httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()
        store.close()


def _get(port: int, path: str) -> tuple[int, Any]:
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path)
    response = conn.getresponse()
    return response.status, json.loads(response.read())


def _post(port: int, path: str, body: object, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    conn.request("POST", path, body=raw, headers=LOCAL if headers is None else headers)
    response = conn.getresponse()
    return response.status, json.loads(response.read())


def test_chain_and_graph_endpoints(port: int) -> None:
    status, chains = _get(port, "/api/chains?limit=1")
    assert status == 200 and chains["limit"] == 1 and len(chains["chains"]) == 1
    chain_id = chains["chains"][0]["chain_id"]
    status, chain = _get(port, "/api/chains/" + chain_id)
    assert status == 200 and chain["chain_id"] == chain_id and chain["timeline"]
    status, graph = _get(port, "/api/graph?chain=" + chain_id)
    assert status == 200 and graph["nodes"] and graph["edges"]
    assert _get(port, "/api/graph") == (200, {"nodes": [], "edges": []})
    assert _get(port, "/api/chains/no-such-chain")[0] == 404
    assert _get(port, "/api/nothing")[0] == 404


def test_hunt_through_the_api_answers_every_query(port: int, tmp_path: Path) -> None:
    status, found = _post(port, "/api/hunt", {"sql": "SELECT count(*) AS n FROM events_deduped", "limit": "many"})
    assert (status, found["rows"]) == (200, [[516]])
    outside = tmp_path / "outside.csv"
    outside.write_text("secret\noutside-the-case\n", encoding="utf-8")
    for sql in ("DELETE FROM events", "SELECT nothing_here FROM events", f"SELECT * FROM '{outside.as_posix()}'"):
        status, refused = _post(port, "/api/hunt", {"sql": sql})
        assert status == 400 and refused["error"]
        assert "outside-the-case" not in json.dumps(refused)


def test_posts_are_checked_before_they_are_read(port: int) -> None:
    assert _post(port, "/api/elsewhere", {})[0] == 404
    assert _post(port, "/logout", {}) == (200, {})
    assert _post(port, "/api/hunt", {"sql": "SELECT 1"}, {"Content-Type": "application/json"})[0] == 403
    # Refused on the declared length alone; the body is never read.
    conn = HTTPConnection("127.0.0.1", port, timeout=10)
    conn.putrequest("POST", "/api/hunt")
    conn.putheader("Content-Length", "100001")
    conn.endheaders()
    response = conn.getresponse()
    assert response.status == 400 and b"too large" in response.read()


def test_page_arguments_are_clamped() -> None:
    assert _page_args({}, 25) == (25, 0)
    assert _page_args({"limit": ["x"], "offset": ["y"]}, 25) == (25, 0)
    assert _page_args({"limit": ["0"], "offset": ["-5"]}, 25) == (1, 0)
    assert _page_args({"limit": ["9999"], "offset": ["99999999999"]}, 25) == (500, 10_000_000)


class _FakeServer:
    """Stands in for the listening socket, so serve() can be run to its end."""

    made: list[_FakeServer] = []

    def __init__(self, address: tuple[str, int], handler: object) -> None:
        self.server_address = (address[0], 8765)
        self.socket = object()
        self.closed = False
        _FakeServer.made.append(self)

    def serve_forever(self) -> None:
        raise KeyboardInterrupt

    def server_close(self) -> None:
        self.closed = True


@pytest.fixture()
def fake_server(monkeypatch: pytest.MonkeyPatch) -> list[_FakeServer]:
    _FakeServer.made = []
    monkeypatch.setattr(web, "ThreadingHTTPServer", _FakeServer)
    return _FakeServer.made


def test_serve_on_loopback_prints_the_address_and_no_token(
    tmp_path: Path, fake_server: list[_FakeServer], capsys: pytest.CaptureFixture[str]
) -> None:
    with CaseStore(tmp_path / "case.duckdb") as store:
        serve(store, "lab", "127.0.0.1", 0)
    assert capsys.readouterr().out == "huntwright UI at http://127.0.0.1:8765/\n"
    assert fake_server[0].closed


def test_serve_outside_loopback_makes_a_token_and_warns_without_tls(
    tmp_path: Path, fake_server: list[_FakeServer], capsys: pytest.CaptureFixture[str]
) -> None:
    with CaseStore(tmp_path / "case.duckdb") as store:
        serve(store, "lab", "192.0.2.10", 0, allow_remote=True)
        made = capsys.readouterr().out.splitlines()
        assert made[0].startswith("warning: the UI is served without TLS")
        assert made[-2] == "huntwright UI at http://192.0.2.10:8765/"
        assert made[-1].startswith("access token: ") and len(made[-1].removeprefix("access token: ")) >= 32
        # A token the operator supplied is not printed back.
        token_file = tmp_path / "token"
        token_file.write_text("t" * 40, encoding="utf-8")
        serve(store, "lab", "192.0.2.10", 0, allow_remote=True, token_file=token_file)
        assert "access token: " not in capsys.readouterr().out
        with pytest.raises(RemoteBindError):
            serve(store, "lab", "192.0.2.10", 0)
    assert all(item.closed for item in fake_server)
