"""Inventory snapshots stay out of the event timeline."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.files import dataset_name, is_inventory
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore
from tracewright.web.server import _graph


def test_snapshot_is_context_for_a_role_alert(tmp_path: Path) -> None:
    state = tmp_path / "export" / "entra-tenant-state"
    audits = tmp_path / "export" / "entra-lab"
    state.mkdir(parents=True)
    audits.mkdir()
    (state / "users.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "user-ada",
                        "displayName": "Ada Example",
                        "userPrincipalName": "ada@example.com",
                    }
                ),
                json.dumps(
                    {
                        "id": "user-ops",
                        "displayName": "password=SuperSecretValue123",
                        "userPrincipalName": "ops@example.com",
                    }
                ),
                "{not-json",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (state / "roleAssignments.jsonl").write_text(
        json.dumps(
            {
                "id": "ra-1",
                "principalId": "user-ada",
                "roleDefinitionName": "Global Administrator",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (state / "applications.jsonl").write_text(
        json.dumps({"id": "app-obj", "appId": "app-1", "displayName": "Sync"}) + "\n",
        encoding="utf-8",
    )
    (state / "conditionalAccess.jsonl").write_text(
        json.dumps({"displayName": "Require MFA", "state": "enabled"}) + "\n",
        encoding="utf-8",
    )

    def audit(when: str, target: str, role: str) -> dict[str, object]:
        return {
            "activityDateTime": when,
            "activityDisplayName": "Add member to role",
            "result": "success",
            "initiatedBy": {"user": {"userPrincipalName": "ops@example.com"}},
            "targetResources": [
                {"type": "User", "userPrincipalName": target},
                {"type": "Role", "displayName": role},
            ],
        }

    (audits / "directoryAudits.jsonl").write_text(
        json.dumps(audit("2026-12-06T19:05:00Z", "ada@example.com", "Exchange Administrator"))
        + "\n"
        + json.dumps(audit("2026-12-06T20:30:00Z", "bob@example.com", "Global Administrator"))
        + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    baseline = ingest_paths(store, [state])
    assert baseline.stored == 0
    assert baseline.inventory_stored == 4
    assert baseline.inventory_unrecognized == 1
    assert baseline.malformed >= 1
    _report, quiet = run_detections(store, packaged_rules_dir())
    assert quiet == []
    ingest_paths(store, [audits])
    sources = store.execute("SELECT src_file FROM events").fetchall()
    assert sources
    assert not any("users.jsonl" in (row[0] or "") for row in sources)
    ada = store.execute(
        "SELECT privileged FROM inventory_principals WHERE user_principal_name = 'ada@example.com'"
    ).fetchone()
    ops = store.execute(
        "SELECT display_name, privileged FROM inventory_principals WHERE object_id = 'user-ops'"
    ).fetchone()
    app = store.execute("SELECT display_name FROM inventory_applications WHERE app_id = 'app-1'").fetchone()
    assert ada is not None and ada[0] is True
    assert ops is not None
    assert "SuperSecretValue123" not in str(ops[0])
    assert ops[1] is False
    assert app is not None and app[0] == "Sync"
    _report, alerts = run_detections(store, packaged_rules_dir())
    ada_alerts = [alert for alert in alerts if any(entity.value == "ada@example.com" for entity in alert.entities)]
    bob_alerts = [alert for alert in alerts if any(entity.value == "bob@example.com" for entity in alert.entities)]
    assert ada_alerts
    assert any("already privileged in the inventory snapshot" in alert.description for alert in ada_alerts)
    assert bob_alerts
    assert all("already privileged in the inventory snapshot" not in alert.description for alert in bob_alerts)
    chain = store.execute("SELECT chain_id FROM chains ORDER BY score DESC LIMIT 1").fetchone()
    assert chain is not None
    graph = _graph(store, str(chain[0]))
    flagged = [node for node in graph["nodes"] if node.get("label") == "ada@example.com"]
    if flagged:
        assert flagged[0]["privileged"] is True
    store.close()


@pytest.mark.parametrize(
    ("folder", "expected"),
    [
        ("entra-state", True),
        ("azure-state", True),
        ("entra-contoso-state", True),
        ("Azure-Prod-State", True),
        ("state", False),
        ("entra-state-old", False),
        ("okta-state", False),
    ],
)
def test_snapshot_folders(folder: str, expected: bool) -> None:
    assert is_inventory(Path("export") / folder / "users.jsonl") is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("logs-windows.sysmon_operational-default.ndjson", "windows.sysmon_operational"),
        ("logs-endpoint.events.process-prod.ndjson.gz", "endpoint.events.process"),
        ("logs-system.auth.ndjson", "system.auth"),
        ("SigninLogs.jsonl", "SigninLogs"),
    ],
)
def test_elastic_stream_names_drop_the_namespace(name: str, expected: str) -> None:
    assert dataset_name(Path(name)) == expected
