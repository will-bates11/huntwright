"""Local HTTP UI. Binds to loopback unless the operator explicitly allows a remote bind.

A remote bind always needs sign-in with an access token, and can serve TLS.
"""

from __future__ import annotations

import json
import ssl
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import ParseResult, parse_qs, unquote, urlparse, urlsplit

import duckdb

from huntwright.files import case_db_path, ensure_case_name
from huntwright.hunt import HuntError, run_hunt
from huntwright.ingest.inventory import privileged_names
from huntwright.report import (
    alert_by_id,
    case_counts,
    chain_by_id,
    list_alerts,
    list_chains,
    load_ingest,
)
from huntwright.store import CaseStore
from huntwright.triage import add_note, history_for, list_cases, notes_for, set_status, stale_count, status_counts
from huntwright.web.access import (
    UNNAMED,
    Access,
    AccessError,
    Operator,
    Operators,
    bearer_from,
    new_token,
    read_token,
    session_from,
)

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
_POSTS = {"/api/hunt", "/api/triage", "/api/notes", "/api/case", "/logout"}
# What a viewer may not do: change triage, or run a query of their own.
_ANALYST_ONLY = {"/api/hunt", "/api/triage", "/api/notes"}
_LOGIN_BODY = 4096
# The case a request is for. A browser tab sends the case it shows with every request, so
# two operators, or two tabs, can work different cases on one server.
_CASE_HEADER = "X-Huntwright-Case"
# Cases other than the one the server started with that may be open at once, and how long
# one stays open unused. An open case is locked against other programs, such as a detect
# run from the command line, so idle ones are let go.
MAX_OPEN_CASES = 8
IDLE_SECONDS = 300

_LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Huntwright sign-in</title>
  <link rel="stylesheet" href="/style.css">
</head>
<body>
  <section class="panel signin">
    <p class="eyebrow">Huntwright</p>
    <h1>Sign in</h1>
    <p class="error">{message}</p>
    <form method="post" action="/login">
      <label for="token">Access token</label>
      <input id="token" name="token" type="password" autocomplete="current-password" required>
      <button type="submit">Sign in</button>
    </form>
  </section>
</body>
</html>
"""


class RemoteBindError(ValueError):
    pass


def tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    except (OSError, ssl.SSLError) as exc:
        raise RemoteBindError(f"cannot load the TLS certificate and key: {exc.__class__.__name__}") from None
    return context


def serve(
    store: CaseStore,
    case: str,
    host: str,
    port: int,
    *,
    allow_remote: bool = False,
    token_file: Path | None = None,
    operators_file: Path | None = None,
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
    case_root: Path | None = None,
) -> None:
    remote = host not in _LOOPBACK
    if remote and not allow_remote:
        raise RemoteBindError("refusing to bind outside loopback without --allow-remote")
    if (tls_cert is None) != (tls_key is None):
        raise RemoteBindError("--tls-cert and --tls-key go together")
    tls = tls_context(tls_cert, tls_key) if tls_cert is not None and tls_key is not None else None
    if operators_file is not None and token_file is not None:
        raise RemoteBindError("--operators and --token-file cannot be used together")
    access = None
    token_printed = None
    if operators_file is not None:
        # Named operators sign in on any bind, loopback included: the file says who may
        # use this UI, and a proxy in front of a loopback bind is the usual way to share it.
        try:
            access = Access(operators=Operators(operators_file), secure_cookie=tls is not None)
        except AccessError as exc:
            raise RemoteBindError(str(exc)) from None
    elif remote:
        try:
            token = read_token(token_file) if token_file is not None else new_token()
        except AccessError as exc:
            raise RemoteBindError(str(exc)) from None
        access = Access(token, secure_cookie=tls is not None)
        if token_file is None:
            token_printed = token
    if remote and tls is None:
        print(
            "warning: the UI is served without TLS, so the access token and session cookie cross the "
            "network in the clear; use --tls-cert and --tls-key or a TLS proxy",
            flush=True,
        )
    cases = Cases(store, case, case_root)
    handler = _handler_factory(store, case, access=access, tls=tls is not None, cases=cases)
    server = ThreadingHTTPServer((host, port), handler)
    if tls is not None:
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    scheme = "https" if tls is not None else "http"
    print(f"huntwright UI at {scheme}://{host}:{server.server_address[1]}/", flush=True)
    if token_printed is not None:
        # Shown once on the operator's own terminal; it is not written anywhere else.
        print(f"access token: {token_printed}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        cases.close()


class Cases:
    """The cases a server can show: the one it started with and others in the same folder.

    The server keeps no "current case". Each request names the case it is for, and one
    that names none gets the case the server started with, so an operator who opens
    another case does not move anyone else, and a write lands in the case its sender was
    looking at.

    The store the server started with belongs to its caller, who closes it. Stores opened
    here are closed here: when unused for IDLE_SECONDS, when more than MAX_OPEN_CASES are
    open, and when the server stops. Callers hold the server's store lock, so a store is
    never closed while a request is using it.
    """

    def __init__(
        self, store: CaseStore, case: str, root: Path | None, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.default = case
        self.root = root
        self._original = store
        self._clock = clock
        self._opened: dict[str, CaseStore] = {}
        self._used: dict[str, float] = {}

    def get(self, case: str | None) -> tuple[str, CaseStore]:
        """The store for a named case, or for the server's own case when none is named."""
        self._close_idle()
        if case is None or case == self.default:
            return self.default, self._original
        if self.root is None:
            raise ValueError("this server shows one case")
        if case not in self._opened:
            self._opened[case] = self._open(case, self.root)
            while len(self._opened) > MAX_OPEN_CASES:
                self._close(min((name for name in self._opened if name != case), key=self._used.__getitem__))
        self._used[case] = self._clock()
        return case, self._opened[case]

    def open_stores(self) -> dict[str, CaseStore]:
        """Every case this server has open, by name. Another connection cannot read them."""
        return {self.default: self._original, **self._opened}

    def close(self) -> None:
        for name in list(self._opened):
            self._close(name)

    def _open(self, case: str, root: Path) -> CaseStore:
        try:
            ensure_case_name(case)
            path = case_db_path(case, root, create=False)
            # On a file system that ignores case, "LAB" would open the case "lab" a second
            # time under another name; only the folder's own spelling names a case.
            if case not in {entry.name for entry in root.iterdir()}:
                raise ValueError(case)
        except (ValueError, OSError):
            # The underlying message names the server's case folder; a remote viewer gets less.
            raise ValueError("no case with that name") from None
        try:
            opened = CaseStore(path)
        except duckdb.Error:
            raise ValueError("that case is in use by another program") from None
        try:
            opened.rebuild_deduped()
        except duckdb.Error:
            opened.close()
            raise ValueError("that case could not be read") from None
        return opened

    def _close_idle(self) -> None:
        now = self._clock()
        for name in [name for name, used in self._used.items() if now - used >= IDLE_SECONDS]:
            self._close(name)

    def _close(self, name: str) -> None:
        self._used.pop(name, None)
        self._opened.pop(name).close()


def _handler_factory(
    store: CaseStore,
    case: str,
    *,
    access: Access | None = None,
    tls: bool = False,
    cases: Cases | None = None,
) -> type[BaseHTTPRequestHandler]:
    # Requests run on their own threads but share one DuckDB connection, which is not
    # safe to use from two threads at once. The lock also covers opening and closing cases.
    store_lock = threading.Lock()
    shown = cases if cases is not None else Cases(store, case, None)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            # Avoid writing request lines that might echo a hunt query.
            return

        # Who the request is from; set once sign-in has been checked.
        _who: Operator = UNNAMED

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if access is not None:
                if parsed.path == "/login":
                    self._login_page(200, "")
                    return
                if parsed.path != "/style.css" and not self._signed_in():
                    if parsed.path.startswith("/api/"):
                        self._error(401, "sign in first")
                    else:
                        self._bytes(303, b"", "text/plain; charset=utf-8", {"Location": "/login"})
                    return
            if parsed.path in _FILES:
                self._static(parsed.path)
                return
            with store_lock:
                try:
                    name, store = shown.get(self.headers.get(_CASE_HEADER))
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._get_api(parsed, parse_qs(parsed.query), name, store)

        def _get_api(self, parsed: ParseResult, query: dict[str, list[str]], name: str, store: CaseStore) -> None:
            if parsed.path == "/api/summary":
                self._json(
                    {
                        "case": name,
                        "sign_in": access is not None,
                        "operator": self._who.name,
                        "can_write": self._who.can_write,
                        "can_switch": shown.root is not None,
                        **_summary(store),
                    }
                )
                return
            if parsed.path == "/api/cases":
                listed = list_cases(shown.root, name, open_stores=shown.open_stores()) if shown.root is not None else []
                self._json({"case": name, "cases": listed})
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
                status = (query.get("status") or [""])[0] or None
                severity = (query.get("severity") or [""])[0] or None
                search = (query.get("q") or [""])[0] or None
                sort = (query.get("sort") or [""])[0] or None
                try:
                    alerts, total = list_alerts(
                        store, limit=limit, offset=offset, status=status, severity=severity, search=search, sort=sort
                    )
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._json({"alerts": alerts, "total": total, "limit": limit, "offset": offset, "status": status})
                return
            if parsed.path.startswith("/api/alerts/"):
                alert_id = unquote(parsed.path.removeprefix("/api/alerts/"))
                alert = alert_by_id(store, alert_id)
                if alert is None:
                    self._error(404, "alert not found")
                    return
                self._json({**alert, "notes": notes_for(store, alert_id), "history": history_for(store, alert_id)})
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
            if self.path == "/login" and access is not None and length > _LOGIN_BODY:
                self._error(400, "sign-in form is too large")
                return
            raw = self.rfile.read(length) if length else b""
            if self.path == "/login" and access is not None:
                self._login(access, raw)
                return
            if access is not None and not self._signed_in():
                self._error(401, "sign in first")
                return
            if self.path not in _POSTS:
                self._error(404, "not found")
                return
            # A cross-site form cannot set this header, so it also stops request forgery.
            if self.headers.get("X-Huntwright-Client") != "local":
                self._error(403, "missing local client header")
                return
            if self.path in _ANALYST_ONLY and not self._who.can_write:
                self._error(403, "this account can only view")
                return
            if self.path == "/logout":
                if access is not None:
                    access.end(session_from(self.headers.get("Cookie")))
                    self._bytes(200, b"{}", "application/json; charset=utf-8", {"Set-Cookie": access.cleared_cookie()})
                else:
                    self._json({})
                return
            try:
                payload = json.loads(raw or b"{}")
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._error(400, "expected JSON")
                return
            if not isinstance(payload, dict):
                self._error(400, "expected a JSON object")
                return
            with store_lock:
                try:
                    if self.path == "/api/case":
                        # Checks that the case can be opened. Nothing is changed for anyone
                        # else: the browser tab that asked sends this case from now on.
                        name, _store = shown.get(_field(payload, "case"))
                        self._json({"case": name})
                        return
                    _name, store = shown.get(self.headers.get(_CASE_HEADER))
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._post_api(payload, store)

        def _post_api(self, payload: dict[str, Any], store: CaseStore) -> None:
            if self.path == "/api/hunt":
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
                return
            # The signed-in operator, never a name from the request.
            author = self._who.name or None
            try:
                if self.path == "/api/triage":
                    self._json(set_status(store, _field(payload, "alert_id"), _field(payload, "status"), author))
                else:
                    self._json(add_note(store, _field(payload, "alert_id"), _field(payload, "text"), author))
            except ValueError as exc:
                # TriageError carries its own message.
                self._error(400, str(exc))

        def _signed_in(self) -> bool:
            """Check sign-in once for a request and remember who it is from."""
            if access is None:
                return True
            who = access.who(session_from(self.headers.get("Cookie")))
            if who is None:
                token = bearer_from(self.headers.get("Authorization"))
                sender = self.client_address[0]
                if token is None or access.throttled(sender):
                    return False
                who = access.operator_for(token)
                if who is None:
                    access.failed(sender)
                    return False
            self._who = who
            return True

        def _login(self, access: Access, raw: bytes) -> None:
            origin = self.headers.get("Origin")
            if origin is not None and origin != "null":
                # A browser names the page a form came from; only this server's own page may sign in.
                parts = urlsplit(origin)
                expected = "https" if tls else "http"
                if parts.scheme != expected or parts.netloc != (self.headers.get("Host") or ""):
                    self._error(403, "sign-in from another site")
                    return
            sender = self.client_address[0]
            if access.throttled(sender):
                self._login_page(429, "Too many failed sign-ins. Wait a minute and try again.")
                return
            try:
                form = parse_qs(raw.decode("utf-8", "replace"), max_num_fields=4)
            except ValueError:
                form = {}
            token = (form.get("token") or [""])[0]
            who = access.operator_for(token) if token else None
            if who is None:
                access.failed(sender)
                self._login_page(401, "That token is not right.")
                return
            session = access.start(who)
            self._bytes(303, b"", "text/plain; charset=utf-8", {"Location": "/", "Set-Cookie": access.cookie(session)})

        def _login_page(self, status: int, message: str) -> None:
            # message is one of the fixed strings above, never request data.
            body = _LOGIN_PAGE.replace("{message}", message).encode()
            self._bytes(status, body, "text/html; charset=utf-8")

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

        def _bytes(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            for name, value in (extra or {}).items():
                self.send_header(name, value)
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


def _field(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    return value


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
    counts = {**case_counts(store), "triage": status_counts(store), "stale_triage": stale_count(store)}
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
