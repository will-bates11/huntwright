"""Inventory snapshots stay out of the event timeline."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from huntwright.detect.run import packaged_rules_dir, run_detections
from huntwright.files import dataset_name, is_inventory
from huntwright.ingest.run import ingest_paths
from huntwright.store import CaseStore
from huntwright.web.server import _graph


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


POLICY_ID = "6f1c1a2e-0b5d-4c1e-9a3b-2d4e5f60718a"
VM_ID = f"{SUB}/resourceGroups/rg-ops/providers/Microsoft.Compute/virtualMachines/vm-ops1"


def _snapshot_case(tmp_path: Path) -> CaseStore:
    """A case with a Conditional Access policy, two Azure resources and a privileged identity."""
    state = tmp_path / "export" / "entra-state"
    state.mkdir(parents=True)
    policies = [
        _policy(id=POLICY_ID, displayName="Require MFA for staff"),
        _policy(id="0a0a0a0a-1111-2222-3333-444444444444", displayName="Block legacy sign-in", state="disabled"),
    ]
    (state / "conditionalAccessPolicies.json").write_text(json.dumps({"value": policies}), encoding="utf-8")
    vm = _resource("vm-ops1", id=VM_ID, type="Microsoft.Compute/virtualMachines", resourceGroup="rg-ops")
    vm["identity"] = {"type": "SystemAssigned", "principalId": "mi-vm-ops1"}
    plain = _resource("site-plain")
    plain.pop("identity")
    (state / "resources.json").write_text(json.dumps({"count": 2, "data": [vm, plain]}), encoding="utf-8")
    (state / "roleAssignments.jsonl").write_text(
        json.dumps({"id": "ra-9", "principalId": "mi-vm-ops1", "roleDefinitionName": "Owner"}) + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    report = ingest_paths(store, [state])
    assert report.stored == 0
    return store


def _ca_audit(when: str, action: str, name: str, policy_id: str) -> dict[str, object]:
    return {
        "activityDateTime": when,
        "activityDisplayName": action,
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "ops@example.com", "ipAddress": "203.0.113.7"}},
        "targetResources": [{"type": "Policy", "displayName": name, "id": policy_id}],
    }


def test_alerts_on_a_policy_say_what_the_snapshot_shows(tmp_path: Path) -> None:
    store = _snapshot_case(tmp_path)
    audits = tmp_path / "export" / "entra-audit"
    audits.mkdir()
    rows = [
        _ca_audit("2026-12-06T19:05:00Z", "Delete conditional access policy", "Require MFA for staff", POLICY_ID),
        # Matched by name alone: the id in this record is not the snapshot's.
        _ca_audit(
            "2026-12-06T19:06:00Z",
            "Delete conditional access policy",
            "Block legacy sign-in",
            "99999999-9999-9999-9999-999999999999",
        ),
        # A policy the snapshot never held.
        _ca_audit(
            "2026-12-06T19:07:00Z",
            "Delete conditional access policy",
            "Old test policy",
            "88888888-8888-8888-8888-888888888888",
        ),
    ]
    (audits / "directoryAudits.jsonl").write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    ingest_paths(store, [audits])
    _report, alerts = run_detections(store, packaged_rules_dir())
    deleted = [alert for alert in alerts if alert.analytic_id == "sigma:hw-entra-ca-policy-deleted"]
    assert deleted
    text = " ".join(alert.description for alert in deleted)
    assert 'Conditional Access policy "Require MFA for staff" in the inventory snapshot of' in text
    assert "enabled; grant requires mfa or compliantDevice or authenticationStrength:Phishing-resistant MFA" in text
    assert "applies to all users; excludes 1 user, 1 group." in text
    assert '"Block legacy sign-in" in the inventory snapshot of' in text and ": disabled;" in text
    assert "Old test policy" not in text
    stored = store.execute(
        "SELECT description FROM alerts WHERE analytic_id = 'sigma:hw-entra-ca-policy-deleted'"
    ).fetchall()
    assert any("Require MFA for staff" in row[0] for row in stored)
    # Detecting again does not add the note twice.
    _report, again = run_detections(store, packaged_rules_dir())
    for alert in again:
        assert alert.description.count("in the inventory snapshot of") == len(
            set(re.findall(r'"[^"]+" in the inventory snapshot', alert.description))
        )
    store.close()


def test_a_user_named_like_a_policy_gets_no_policy_note(tmp_path: Path) -> None:
    store = _snapshot_case(tmp_path)
    audits = tmp_path / "export" / "entra-audit"
    audits.mkdir()
    row = {
        "activityDateTime": "2026-12-06T19:05:00Z",
        "activityDisplayName": "Add member to role",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "ops@example.com"}},
        "targetResources": [
            {"type": "User", "userPrincipalName": "Block legacy sign-in"},
            {"type": "Role", "displayName": "Global Administrator"},
        ],
    }
    (audits / "directoryAudits.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    ingest_paths(store, [audits])
    _report, alerts = run_detections(store, packaged_rules_dir())
    assert alerts
    assert all("Conditional Access policy" not in alert.description for alert in alerts)
    store.close()


def test_alerts_on_a_resource_say_what_the_snapshot_shows(tmp_path: Path) -> None:
    store = _snapshot_case(tmp_path)
    logs = tmp_path / "export" / "azure-activity"
    logs.mkdir()

    def activity(when: str, operation: str, resource_id: str) -> dict[str, object]:
        return {
            "TimeGenerated": when,
            "OperationName": operation,
            "ActivityStatusValue": "Success",
            "Caller": "ops@example.com",
            "CallerIpAddress": "203.0.113.7",
            "ResourceId": resource_id,
        }

    rows = [
        activity("2026-12-06T18:55:00Z", "Microsoft.Compute/virtualMachines/runCommand/action", VM_ID.upper()),
        # A role assignment's id sits under the resource it grants access to.
        activity(
            "2026-12-06T18:58:00Z",
            "Microsoft.Authorization/roleAssignments/write",
            f"{SUB}/resourceGroups/RG-App/providers/Microsoft.Web/sites/site-plain"
            "/providers/Microsoft.Authorization/roleAssignments/11111111-2222-3333-4444-555555555555",
        ),
        # A resource group alone is not named, and an unknown resource gets no note.
        activity(
            "2026-12-06T19:01:00Z",
            "Microsoft.Compute/virtualMachines/runCommand/action",
            f"{SUB}/resourceGroups/rg-ops/providers/Microsoft.Compute/virtualMachines/vm-unknown",
        ),
    ]
    (logs / "AzureActivity.jsonl").write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    run_command = [alert for alert in alerts if alert.analytic_id == "sigma:hw-azure-run-command"]
    assigned = [alert for alert in alerts if alert.analytic_id == "sigma:hw-azure-role-assignment"]
    assert run_command and assigned
    text = " ".join(alert.description for alert in run_command)
    assert (
        'Azure resource "vm-ops1" (microsoft.compute/virtualmachines) in resource group rg-ops in the inventory '
        "snapshot of"
    ) in text
    assert "managed identity (SystemAssigned) that is privileged in the snapshot." in text
    assert "vm-unknown" not in text
    assert "rg-ops in the inventory" in text and "rg-ops: " not in text
    assigned_text = " ".join(alert.description for alert in assigned)
    assert 'Azure resource "site-plain" (microsoft.web/sites) in resource group rg-app' in assigned_text
    assert assigned_text.rstrip().endswith("no managed identity.")
    store.close()


def test_snapshot_notes_are_capped(tmp_path: Path) -> None:
    from huntwright.detect.inventory_context import annotate_targets
    from huntwright.detect.run import StoredAlert

    store = _snapshot_case(tmp_path)
    store.execute(
        """
        INSERT INTO events (event_id, content_hash, event_action, target_resource, extra)
        VALUES ('ev-1', 'h-1', 'Update conditional access policy', ?, '{"TargetResources": "Policy x ' || ? || '"}')
        """,
        [VM_ID, POLICY_ID],
    )
    for number in range(4):
        store.execute(
            "INSERT INTO inventory_resources (object_id, name, resource_type) VALUES (?, ?, 'Microsoft.Web/sites')",
            [f"{SUB.lower()}/resourcegroups/rg/providers/microsoft.web/sites/extra{number}", f"extra{number}"],
        )
        store.execute(
            "INSERT INTO events (event_id, content_hash, event_action, target_resource) VALUES (?, ?, 'write', ?)",
            [f"ev-r{number}", f"h-r{number}", f"{SUB}/resourceGroups/rg/providers/Microsoft.Web/sites/extra{number}"],
        )
    alert = StoredAlert(
        alert_id="a",
        analytic_id="x",
        title="t",
        severity="low",
        event_time=None,
        end_time=None,
        description="Base.",
        tactics=[],
        techniques=[],
        entities=[],
        evidence_count=5,
        evidence_ids=["ev-1", "ev-r0", "ev-r1", "ev-r2", "ev-r3", "missing"],
        source="sigma",
    )
    silent = StoredAlert(**{**alert.__dict__, "alert_id": "b", "evidence_ids": [], "description": "Quiet."})
    annotate_targets(store, [alert, silent])
    assert alert.description.startswith("Base. ")
    assert alert.description.count("Azure resource ") == 2
    assert "3 more Azure resources from the snapshot match this alert." in alert.description
    assert alert.description.count("Conditional Access policy ") == 1
    assert silent.description == "Quiet."
    store.close()


def _lines(path: Path, *records: object) -> None:
    path.write_text("\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8")


def test_snapshot_files_are_typed_by_name_and_bad_records_are_counted(tmp_path: Path) -> None:
    state = tmp_path / "export" / "entra-state"
    state.mkdir(parents=True)
    _lines(state / "groups.jsonl", {"id": "group-1", "displayName": "Finance"}, {"displayName": "no id"})
    _lines(state / "servicePrincipals.jsonl", {"id": "sp-1", "userPrincipalName": "sync@example.com"})
    # A mailbox list in a snapshot folder, keyed by the id it has.
    _lines(state / "mailboxes.jsonl", {"id": "mbx-1", "PrimarySmtpAddress": "ada@example.com"})
    _lines(
        state / "directoryRoles.jsonl",
        # A role with members given as objects, bare ids, a repeat and an empty entry.
        {"id": "role-1", "displayName": "Global Administrator", "members": [{"id": "user-1"}, "user-2", "user-2", ""]},
        {"displayName": "a role with nothing to name it"},
    )
    _lines(state / "applications.jsonl", {"displayName": "an application with no id"})
    _lines(state / "users.jsonl", ["a list, not an object"], {"userPrincipalName": ""}, "{")
    _lines(
        state / "policies.jsonl",
        _policy(grantControls={"operator": "OR", "builtInControls": ["mfa"], "termsOfUse": ["terms-1"]}),
        {"conditions": {}, "grantControls": {}},
        {"id": "/subscriptions/", "type": "Microsoft.Compute/virtualMachines", "name": 5},
    )
    with CaseStore(tmp_path / "case.duckdb") as store:
        report = ingest_paths(store, [tmp_path / "export"])
        principals = dict(store.execute("SELECT object_id, object_type FROM inventory_principals").fetchall())
        privileged = store.execute(
            "SELECT object_id FROM inventory_principals WHERE privileged ORDER BY object_id"
        ).fetchall()
        members = store.execute("SELECT member_ids FROM inventory_roles WHERE object_id = 'role-1'").fetchone()
        controls = store.execute("SELECT grant_controls FROM inventory_ca_policies").fetchone()
        events = store.execute("SELECT count(*) FROM events").fetchone()
    assert principals == {
        "group-1": "group",
        "sp-1": "servicePrincipal",
        "mbx-1": "mailbox",
        # Members of a privileged role that no principal file names.
        "user-1": "principal",
        "user-2": "principal",
    }
    assert privileged == [("user-1",), ("user-2",)]
    assert members is not None and json.loads(members[0]) == ["user-1", "user-2"]
    assert controls is not None and "termsOfUse" in json.loads(controls[0])
    assert events == (0,)
    assert report.inventory_files == 7
    assert report.inventory_stored == 6
    # No id, or nothing that says what the record is.
    assert report.inventory_unrecognized == 5
    assert report.malformed == 2


def test_an_exchange_mailbox_list_is_loaded_beside_its_owners(tmp_path: Path) -> None:
    export = tmp_path / "export"
    state = export / "entra-state"
    state.mkdir(parents=True)
    owner = "11111111-1111-4111-8111-111111111111"
    _lines(state / "users.jsonl", {"id": owner, "displayName": "Ada Example", "userPrincipalName": "ada@example.com"})
    # What `Get-Mailbox | ConvertTo-Json` writes: one array, with Exchange's own field names.
    (export / "mailboxes.json").write_text(
        json.dumps(
            [
                {
                    "Id": "Ada Example",
                    "Guid": "22222222-2222-4222-8222-222222222222",
                    "ExternalDirectoryObjectId": owner,
                    "UserPrincipalName": "ada@example.com",
                    "PrimarySmtpAddress": "ada@example.com",
                    "DisplayName": "Ada Example",
                    "RecipientTypeDetails": "UserMailbox",
                },
                {"PrimarySmtpAddress": "shared@example.com", "RecipientTypeDetails": "SharedMailbox"},
                {"RecipientTypeDetails": "a mailbox with nothing to name it"},
            ]
        ),
        encoding="utf-8",
    )
    with CaseStore(tmp_path / "case.duckdb") as store:
        report = ingest_paths(store, [export])
        rows = store.execute(
            "SELECT object_id, object_type, user_principal_name FROM inventory_principals ORDER BY 2, 1"
        ).fetchall()
        events = store.execute("SELECT count(*) FROM events").fetchone()
    assert rows == [
        ("22222222-2222-4222-8222-222222222222", "mailbox", "ada@example.com"),
        ("shared@example.com", "mailbox", "shared@example.com"),
        # The owner's own row is still a user.
        (owner, "user", "ada@example.com"),
    ]
    assert events == (0,)
    assert (report.inventory_files, report.inventory_stored, report.inventory_unrecognized) == (2, 3, 1)
    assert report.skipped_files == []
