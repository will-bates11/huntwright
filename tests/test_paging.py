"""Paging for the report and the UI. Values are synthetic."""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from tracewright.report import build_report, render_markdown
from tracewright.store import CaseStore
from tracewright.web.server import _graph, _handler_factory, _summary


def _seed(store: CaseStore, count: int) -> None:
    when = datetime(2026, 12, 6, 18, 0, 0)
    entities = json.dumps([{"type": "user", "value": "ada"}])
    timeline = json.dumps([{"time": "2026-12-06T18:00:00Z", "severity": "low", "title": "one"}])
    store.con.executemany(
        """
        INSERT INTO chains (
            chain_id, title, event_time, end_time, score, tactics, techniques, summary, entities, timeline
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                f"c{index:05d}",
                f"chain {index}",
                when,
                when,
                float(count - index),
                "initial-access",
                "T1078",
                "synthetic",
                entities,
                timeline,
            )
            for index in range(count)
        ],
    )
    store.con.executemany(
        """
        INSERT INTO alerts (
            alert_id, analytic_id, title, severity, event_time, end_time, description,
            tactics, techniques, entities, evidence_count, evidence_ids, source
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                f"a{index:05d}",
                "TW-TEST",
                f"alert {index}",
                "low",
                when,
                when,
                "synthetic",
                "initial-access",
                "T1078",
                entities,
                1,
                "[]",
                "native",
            )
            for index in range(count)
        ],
    )


def test_summary_and_report_stay_bounded(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    _seed(store, 20_000)
    summary = _summary(store)
    encoded = json.dumps(summary).encode()
    assert len(encoded) < 1_000_000
    assert summary["chains"] == 20_000
    assert summary["alerts"] == 20_000
    assert summary["selected"]["chain_id"] == "c00000"

    report = build_report(store)
    assert report["report_truncated"] is True
    assert report["chains_shown"] == 50
    assert report["alerts_shown"] == 200
    assert report["chains"] == 20_000
    markdown = render_markdown(report)
    assert "20000" in markdown
    assert "Pass --full" in markdown
    assert "chain 19999" not in markdown

    full = build_report(store, full=True)
    assert full["report_truncated"] is False
    assert full["chains_shown"] == 20_000
    assert full["alerts_shown"] == 20_000

    wide = [{"type": "user", "value": f"user-{index:02d}"} for index in range(25)]
    store.execute("UPDATE chains SET entities = ? WHERE chain_id = ?", [json.dumps(wide), "c00000"])
    graph = _graph(store, "c00000")
    ys = [node["y"] for node in graph["nodes"]]
    assert len(ys) == 25
    assert all(ys[index + 1] - ys[index] >= 20 for index in range(24))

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
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", "/")
        page = conn.getresponse()
        body = page.read()
        assert page.status == 200
        assert b"chains-next" in body
        assert b"alerts-next" in body
        conn.request("GET", "/api/summary")
        summary_body = conn.getresponse().read()
        assert len(summary_body) < 1_000_000
        conn.request("GET", "/api/chains?limit=2&offset=50")
        payload = json.loads(conn.getresponse().read())
        assert [item["chain_id"] for item in payload["chains"]] == ["c00050", "c00051"]
        assert payload["total"] == 20_000
        conn.request("GET", "/api/alerts?limit=1&offset=3")
        alerts = json.loads(conn.getresponse().read())
        assert alerts["alerts"][0]["alert_id"] == "a00003"
        conn.request("GET", "/api/chains?limit=nope&offset=-4")
        fallback = json.loads(conn.getresponse().read())
        assert fallback["limit"] == 50
        assert fallback["offset"] == 0
        assert fallback["chains"][0]["chain_id"] == "c00000"
        conn.request("GET", "/api/chains/" + "x" * 201)
        missing = conn.getresponse()
        assert missing.status == 404
        missing.read()
    finally:
        server.shutdown()  # type: ignore[attr-defined]
        store.close()
