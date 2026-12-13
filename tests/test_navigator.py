"""ATT&CK Navigator layer export. Values are synthetic."""

from __future__ import annotations

import json
from pathlib import Path

from tracewright.cli import main as cli_main
from tracewright.files import case_db_path
from tracewright.report import build_navigator_layer
from tracewright.store import CaseStore


def test_navigator_layer(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    rows = [
        ("a1", "sigma:tw-inbox-rule", "low", "T1564.008", '[{"type": "user", "value": "alex@example.com"}]'),
        ("a2", "sigma:tw-inbox-rule-hiding", "medium", "T1564.008", "[]"),
        ("a3", "TW-SPRAY-002", "high", "T1110.003,T1110", "[]"),
        ("a4", "TW-ODD-001", "critical", "not-a-technique,t1003.006", "[]"),
    ]
    for alert_id, analytic, severity, techniques, entities in rows:
        store.execute(
            "INSERT INTO alerts (alert_id, analytic_id, title, severity, techniques, entities) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [alert_id, analytic, "t", severity, techniques, entities],
        )
    layer = build_navigator_layer(store, "Tracewright case demo")
    store.close()
    by_id = {item["techniqueID"]: item for item in layer["techniques"]}
    assert layer["domain"] == "enterprise-attack"
    assert set(by_id) == {"T1564", "T1564.008", "T1110", "T1110.003", "T1003", "T1003.006"}
    # Highest severity wins, and every analytic that mapped there is named.
    assert by_id["T1564.008"]["score"] == 2
    assert by_id["T1564.008"]["comment"] == "sigma:tw-inbox-rule, sigma:tw-inbox-rule-hiding"
    assert {"name": "alerts", "value": "2"} in by_id["T1564.008"]["metadata"]
    # A parent with no alert of its own is listed only to expand its sub-techniques.
    assert by_id["T1564"] == {"techniqueID": "T1564", "enabled": True, "showSubtechniques": True}
    assert by_id["T1110"]["score"] == 3 and by_id["T1110"]["showSubtechniques"] is True
    assert by_id["T1003.006"]["score"] == 4
    # Entities never reach the layer.
    assert "alex" not in json.dumps(layer)


def test_navigator_layer_from_cli(tmp_path: Path) -> None:
    cases = tmp_path / "cases"
    CaseStore(case_db_path("demo", cases)).close()
    out = tmp_path / "layer.json"
    assert (
        cli_main(["report", "--case-dir", str(cases), "--case", "demo", "--format", "navigator", "--output", str(out)])
        == 0
    )
    layer = json.loads(out.read_text(encoding="utf-8"))
    assert layer["name"] == "Tracewright case demo" and layer["techniques"] == []
