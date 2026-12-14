"""Local HTTP UI. Binds to loopback unless the operator explicitly allows a remote bind."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import ParseResult, parse_qs, unquote, urlparse

from tracewright.hunt import HuntError, run_hunt
from tracewright.ingest.inventory import privileged_names
from tracewright.report import (
    alert_by_id,
    case_counts,
    chain_by_id,
    list_alerts,
    list_chains,
    load_ingest,
)
from tracewright.store import CaseStore

_CHAIN_PAGE = 50
_ALERT_PAGE = 50
_GRAPH_ROW = 28
_GRAPH_MAX = 40

_STATIC = Path(__file__).resolve().parent / "static"
_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
}
_LOOPBACK = {"127.0.0.1", "::1", "localhost"}


class RemoteBindError(ValueError):
    pass


def serve(store: CaseStore, case: str, host: str, port: int, *, allow_remote: bool = False) -> None:
    if host not in _LOOPBACK and not allow_remote:
        raise RemoteBindError("refusing to bind outside loopback without --allow-remote")
    if allow_remote and host not in _LOOPBACK:
        print(
            "warning: --allow-remote exposes this case on the network with no authentication",
            flush=True,
        )
    handler = _handler_factory(store, case)
    server = ThreadingHTTPServer((host, port), handler)
    print(f"tracewright UI at http://{host}:{server.server_address[1]}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _handler_factory(store: CaseStore, case: str) -> type[BaseHTTPRequestHandler]:
    # Requests run on their own threads but share one DuckDB connection, which is not
    # safe to use from two threads at once.
    store_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            # Avoid writing request lines that might echo a hunt query.
            return

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path in _FILES:
                self._static(parsed.path)
                return
            with store_lock:
                self._get_api(parsed, parse_qs(parsed.query))

        def _get_api(self, parsed: ParseResult, query: dict[str, list[str]]) -> None:
            if parsed.path == "/api/summary":
                self._json({"case": case, **_summary(store)})
                return
            if parsed.path == "/api/chains":
                limit, offset = _page_args(query, _CHAIN_PAGE)
                chains, total = list_chains(store, limit=limit, offset=offset, include_timeline=False)
                self._json({"chains": chains, "total": total, "limit": limit, "offset": offset})
                return
            if parsed.path.startswith("/api/chains/"):
                chain_id = unquote(parsed.path.removeprefix("/api/chains/"))
                found = chain_by_id(store, chain_id)
                if found is None:
                    self._error(404, "chain not found")
                    return
                self._json(found)
                return
            if parsed.path == "/api/alerts":
                limit, offset = _page_args(query, _ALERT_PAGE)
                alerts, total = list_alerts(store, limit=limit, offset=offset)
                self._json({"alerts": alerts, "total": total, "limit": limit, "offset": offset})
                return
            if parsed.path.startswith("/api/alerts/"):
                alert = alert_by_id(store, unquote(parsed.path.removeprefix("/api/alerts/")))
                if alert is None:
                    self._error(404, "alert not found")
                    return
                self._json(alert)
                return
            if parsed.path == "/api/graph":
                chain_id = (query.get("chain") or [""])[0]
                self._json(_graph(store, chain_id))
                return
            self._error(404, "not found")

        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = -1
            if length < 0:
                self._error(400, "bad Content-Length")
                return
            if length > 100_000:
                self._error(400, "query is too large")
                return
            raw = self.rfile.read(length) if length else b""
            if self.path != "/api/hunt":
                self._error(404, "not found")
                return
            if self.headers.get("X-Tracewright-Client") != "local":
                self._error(403, "missing local client header")
                return
            try:
                payload = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                self._error(400, "expected JSON")
                return
            sql = str(payload.get("sql") or "")
            try:
                limit = int(payload.get("limit") or 100)
            except (TypeError, ValueError):
                limit = 100
            try:
                with store_lock:
                    result = run_hunt(store, sql, limit)
            except HuntError as exc:
                self._error(400, str(exc))
                return
            self._json(result)

        def _static(self, route: str) -> None:
            name, content_type = _FILES[route]
            body = (_STATIC / name).read_bytes()
            self._bytes(200, body, content_type)

        def _json(self, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, default=str).encode()
            self._bytes(200, body, "application/json; charset=utf-8")

        def _error(self, status: int, message: str) -> None:
            body = json.dumps({"error": message}).encode()
            self._bytes(status, body, "application/json; charset=utf-8")

        def _bytes(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.close_connection = True
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

    return Handler


def _page_args(query: dict[str, list[str]], default_limit: int) -> tuple[int, int]:
    try:
        limit = int((query.get("limit") or [str(default_limit)])[0])
    except (TypeError, ValueError):
        limit = default_limit
    try:
        offset = int((query.get("offset") or ["0"])[0])
    except (TypeError, ValueError):
        offset = 0
    if limit < 1:
        limit = 1
    if limit > 500:
        limit = 500
    if offset < 0:
        offset = 0
    if offset > 10_000_000:
        offset = 10_000_000
    return limit, offset


def _summary(store: CaseStore) -> dict[str, Any]:
    store.rebuild_deduped()
    counts = case_counts(store)
    selected_rows, _total = list_chains(store, limit=1, offset=0, include_timeline=True)
    selected = selected_rows[0] if selected_rows else None
    return {
        **counts,
        "ingest": load_ingest(store),
        "selected": selected,
        "graph": _graph_for(store, selected) if selected else {"nodes": [], "edges": []},
    }


def _graph(store: CaseStore, chain_id: str) -> dict[str, Any]:
    chain = chain_by_id(store, chain_id) if chain_id else None
    return _graph_for(store, chain)


def _graph_for(store: CaseStore, chain: dict[str, Any] | None) -> dict[str, Any]:
    entities = chain.get("entities", []) if chain else []
    nodes = []
    drawn = 0
    for index, entity in enumerate(entities):
        if not isinstance(entity, dict):
            continue
        node: dict[str, Any] = {
            "id": f"n{index}",
            "type": entity.get("type"),
            "label": str(entity.get("value", ""))[:80],
        }
        # One row per entity. A second row of labels would sit on the same y.
        if drawn < _GRAPH_MAX:
            node["x"] = 28
            node["y"] = 20 + drawn * _GRAPH_ROW
            drawn += 1
        nodes.append(node)
    edges = []
    positioned = [node for node in nodes if "y" in node]
    for left, right in zip(positioned, positioned[1:], strict=False):
        if left["type"] != right["type"]:
            edges.append({"source": left["id"], "target": right["id"]})
    if len(positioned) > 2 and not edges:
        edges.append({"source": positioned[0]["id"], "target": positioned[1]["id"]})
    known = privileged_names(store)
    for node in nodes:
        label = str(node.get("label") or "").strip().lower()
        node["privileged"] = bool(label) and label in known
    return {"nodes": nodes, "edges": edges}
