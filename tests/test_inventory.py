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


SECRET = "Synth" + "Value9x"
SUB = "/subscriptions/00000000-0000-0000-0000-000000000001"


def _policy(**changes: object) -> dict[str, object]:
    policy: dict[str, object] = {
        "id": "ca-1",
        "displayName": f"Require MFA password={SECRET}",
        "state": "enabled",
        "modifiedDateTime": "2026-12-01T10:00:00Z",
        "conditions": {
            "clientAppTypes": ["all"],
            "users": {
                "includeUsers": ["All"],
                "excludeUsers": ["user-breakglass"],
                "includeGroups": [],
                "excludeGroups": ["group-sync"],
                "includeRoles": ["62e90394-69f5-4237-9190-012177145e10"],
                "excludeRoles": [],
            },
            "applications": {"includeApplications": ["All"], "excludeApplications": ["app-1"]},
            "locations": {"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]},
        },
        "grantControls": {
            "operator": "OR",
            "builtInControls": ["mfa", "compliantDevice"],
            "authenticationStrength": {
                "id": "00000000-0000-0000-0000-000000000004",
                "displayName": "Phishing-resistant MFA",
            },
        },
        "sessionControls": {
            "signInFrequency": {"value": 4, "type": "hours", "isEnabled": True},
            "persistentBrowser": None,
        },
    }
    policy.update(changes)
    return policy


def test_conditional_access_policies_are_stored(tmp_path: Path) -> None:
    state = tmp_path / "entra-state"
    state.mkdir()
    graph_page = {"@odata.context": "https://graph.microsoft.com/v1.0/$metadata", "value": [_policy()]}
    (state / "conditionalAccessPolicies.json").write_text(json.dumps(graph_page), encoding="utf-8")
    odd = [
        _policy(id="ca-2", conditions="not an object", grantControls="block"),
        {"conditions": {}, "grantControls": {}},
    ]
    (state / "more-policies.json").write_text(json.dumps(odd), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    report = ingest_paths(store, [state])
    assert report.inventory_stored == 2
    assert report.inventory_unrecognized == 1
    row = store.execute(
        """
        SELECT display_name, state, include_users, exclude_users, exclude_groups, include_roles,
               include_applications, exclude_applications, client_app_types, exclude_locations,
               grant_operator, grant_controls, session_controls, modified_time
        FROM inventory_ca_policies WHERE object_id = 'ca-1'
        """
    ).fetchone()
    assert row is not None
    assert SECRET not in row[0]
    assert row[1] == "enabled"
    assert json.loads(row[2]) == ["All"]
    assert json.loads(row[3]) == ["user-breakglass"]
    assert json.loads(row[4]) == ["group-sync"]
    assert json.loads(row[5]) == ["62e90394-69f5-4237-9190-012177145e10"]
    assert json.loads(row[6]) == ["All"] and json.loads(row[7]) == ["app-1"]
    assert json.loads(row[8]) == ["all"] and json.loads(row[9]) == ["AllTrusted"]
    assert row[10] == "OR"
    assert json.loads(row[11]) == ["mfa", "compliantDevice", "authenticationStrength:Phishing-resistant MFA"]
    assert json.loads(row[12]) == ["signInFrequency"]
    assert str(row[13]) == "2026-12-01 10:00:00"
    odd_row = store.execute(
        "SELECT include_users, grant_controls FROM inventory_ca_policies WHERE object_id = 'ca-2'"
    ).fetchone()
    assert odd_row == ("[]", "[]")
    # A policy snapshot is not an event and changes no detection.
    assert store.execute("SELECT count(*) FROM events").fetchone() == (0,)
    store.close()


def _resource(name: str, **changes: object) -> dict[str, object]:
    resource: dict[str, object] = {
        "id": f"{SUB}/resourceGroups/RG-App/providers/Microsoft.Web/sites/{name}",
        "name": name,
        "type": "Microsoft.Web/sites",
        "kind": "app",
        "location": "eastus",
        "resourceGroup": "rg-app",
        "subscriptionId": "00000000-0000-0000-0000-000000000001",
        "tenantId": "00000000-0000-0000-0000-0000000000aa",
        "sku": {"name": "P1v3"},
        "identity": {
            "type": "SystemAssigned, UserAssigned",
            "principalId": "mi-system",
            "userAssignedIdentities": {f"{SUB}/x/uami": {"principalId": "mi-user", "clientId": "c-1"}},
        },
        "properties": {"connectionString": f"Server=db.corp.example;Password={SECRET}"},
        "tags": {"owner": f"token={SECRET}"},
    }
    resource.update(changes)
    return resource


def test_resource_graph_documents_are_stored(tmp_path: Path) -> None:
    state = tmp_path / "azure-state"
    state.mkdir()
    long_name = "app-" + "x" * 240
    graph = {
        "count": 3,
        "data": [_resource("web-1"), _resource(long_name), "not a row"],
        "skip_token": None,
        "total_records": 3,
    }
    (state / "resources.json").write_text(json.dumps(graph), encoding="utf-8")
    # The same site again from `az resource list`, its id in other case.
    again = _resource("web-1", location="westus")
    again["id"] = str(again["id"]).upper()
    (state / "resource-list.json").write_text(json.dumps([again, {"id": 5, "type": "x"}]), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    report = ingest_paths(store, [state])
    assert report.inventory_stored == 3
    assert report.inventory_unrecognized == 2
    rows = store.execute(
        "SELECT object_id, name, resource_type, identity_type, identity_principal_ids, sku FROM inventory_resources"
    ).fetchall()
    assert len(rows) == 2
    by_name = {row[1]: row for row in rows}
    web = by_name["web-1"]
    assert web[0].endswith("/providers/microsoft.web/sites/web-1")
    assert web[2] == "microsoft.web/sites"
    assert json.loads(web[4]) == ["mi-system", "mi-user"]
    assert web[5] == "P1v3"
    assert by_name[long_name[:200]][0].endswith(long_name.lower())
    stored_text = json.dumps(store.execute("SELECT * FROM inventory_resources").fetchall(), default=str)
    assert SECRET not in stored_text
    assert "connectionString" not in stored_text and "db.corp.example" not in stored_text
    # Loading the file again replaces its rows rather than adding to them.
    ingest_paths(store, [state])
    assert store.execute("SELECT count(*) FROM inventory_resources").fetchone() == (2,)
    store.close()
