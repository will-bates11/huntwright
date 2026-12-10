import json
import threading
import time
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from tracewright.store import CaseStore
from tracewright.web.server import _handler_factory, serve


def test_ui_is_loopback_and_requires_client_header(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    store.rebuild_deduped(force=True)
    server_box: dict[str, object] = {}

    def run() -> None:
        handler = _handler_factory(store, "lab")
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server_box["server"] = httpd
        httpd.serve_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    for _ in range(50):
        if "server" in server_box:
            break
        time.sleep(0.05)
    server = server_box["server"]
    port = server.server_address[1]  # type: ignore[attr-defined]
    try:
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/")
        page = conn.getresponse()
        body = page.read()
        assert page.status == 200
        assert b"Tracewright" in body
        conn.request("POST", "/api/hunt", body=b'{"sql":"DELETE FROM events"}')
        denied = conn.getresponse()
        assert denied.status == 403
        denied.read()
        conn.request(
            "POST",
            "/api/hunt",
            body=b'{"sql":"SELECT 1 AS ok"}',
            headers={"X-Tracewright-Client": "local", "Content-Type": "application/json"},
        )
        allowed = conn.getresponse()
        payload = json.loads(allowed.read())
        assert allowed.status == 200
        assert payload["rows"] == [[1]]
    finally:
        server.shutdown()  # type: ignore[attr-defined]
        store.close()


def test_serve_symbol_exists() -> None:
    assert callable(serve)
