"""Local HTTP UI. Binds to loopback unless the operator explicitly allows a remote bind."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from tracewright.hunt import HuntError, run_hunt
from tracewright.report import build_report
from tracewright.store import CaseStore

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
            if parsed.path == "/api/summary":
                self._json({"case": case, **_summary(store)})
                return
            if parsed.path == "/api/chains":
                self._json({"chains": _chains(store, full=False)})
                return
            if parsed.path.startswith("/api/chains/"):
                chain_id = parsed.path.removeprefix("/api/chains/")
                found = _chain(store, chain_id)
                if found is None:
                    self._error(404, "chain not found")
                    return
                self._json(found)
                return
            if parsed.path == "/api/alerts":
                report = build_report(store)
                self._json({"alerts": report["alert_list"]})
                return
            if parsed.path == "/api/graph":
                query = parse_qs(parsed.query)
                chain_id = (query.get("chain") or [""])[0]
                self._json(_graph(store, chain_id))
                return
            self._error(404, "not found")

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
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


def _summary(store: CaseStore) -> dict[str, Any]:
    report = build_report(store)
    chains = report["attack_chains"]
    first_id = chains[0]["chain_id"] if chains else ""
    return {
        "events": report["events"],
        "deduped_events": report["deduped_events"],
        "alerts": report["alerts"],
        "chains": report["chains"],
        "first_event": report["first_event"],
        "last_event": report["last_event"],
        "ingest": report["ingest"],
        "attack_chains": chains,
        "alert_list": report["alert_list"],
        "graph": _graph(store, first_id) if first_id else {"nodes": [], "edges": []},
    }


def _chains(store: CaseStore, full: bool) -> list[dict[str, Any]]:
    report = build_report(store)
    chains = report["attack_chains"]
    if full:
        return chains
    slim = []
    for chain in chains:
        item = dict(chain)
        item.pop("timeline", None)
        slim.append(item)
    return slim


def _chain(store: CaseStore, chain_id: str) -> dict[str, Any] | None:
    for chain in _chains(store, full=True):
        if chain.get("chain_id") == chain_id:
            return chain
    return None


def _graph(store: CaseStore, chain_id: str) -> dict[str, Any]:
    chain = _chain(store, chain_id) if chain_id else None
    entities = chain.get("entities", []) if chain else []
    nodes = []
    for index, entity in enumerate(entities):
        if not isinstance(entity, dict):
            continue
        nodes.append(
            {
                "id": f"n{index}",
                "type": entity.get("type"),
                "label": str(entity.get("value", ""))[:80],
            }
        )
    edges = []
    # Alerts in the chain already co-mention these entities. Connect each node to the next
    # of a different type so the graph shows the path without a second heavy query.
    for left, right in zip(nodes, nodes[1:], strict=False):
        if left["type"] != right["type"]:
            edges.append({"source": left["id"], "target": right["id"]})
    if len(nodes) > 2 and not edges:
        edges.append({"source": nodes[0]["id"], "target": nodes[1]["id"]})
    return {"nodes": nodes, "edges": edges}
