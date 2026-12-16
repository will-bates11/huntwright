"""TW-CA-001: an enabled Conditional Access policy updated so that it protects less."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.ingest.capolicy import policy_weakening
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

POLICY_ID = "6f1c1a2e-0b5d-4c1e-9a3b-2d4e5f60718a"
BREAK_GLASS = "11111111-aaaa-bbbb-cccc-000000000001"
ATTACKER = "22222222-aaaa-bbbb-cccc-000000000002"


def _policy(**changes: Any) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "id": POLICY_ID,
        "displayName": "Require MFA for staff",
        "state": "enabled",
        "conditions": {
            "users": {"includeUsers": ["All"], "excludeUsers": [BREAK_GLASS], "excludeGroups": []},
            "applications": {"includeApplications": ["All"], "excludeApplications": []},
            "locations": {"includeLocations": ["All"], "excludeLocations": []},
        },
        "grantControls": {"operator": "OR", "builtInControls": ["mfa"]},
    }
    policy.update(changes)
    return policy


def _with(policy: dict[str, Any], path: str, value: object) -> dict[str, Any]:
    changed = copy.deepcopy(policy)
    node = changed
    keys = path.split(".")
    for key in keys[:-1]:
        node = node[key]
    node[keys[-1]] = value
    return changed


class _View:
    """The normalizer's record view: get over several key names."""

    def __init__(self, record: dict[str, Any]) -> None:
        self.record = record

    def get(self, *names: str) -> object:
        for name in names:
            if name in self.record:
                return self.record[name]
        return None


def _update(old: dict[str, Any], new: dict[str, Any], **record: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "activityDateTime": "2026-12-06T19:05:00Z",
        "activityDisplayName": "Update conditional access policy",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": "ops@example.com", "ipAddress": "203.0.113.7"}},
        "targetResources": [
            {
                "type": "Policy",
                "displayName": str(new.get("displayName")),
                "id": POLICY_ID,
                "modifiedProperties": [
                    {
                        "displayName": "ConditionalAccessPolicy",
                        "oldValue": json.dumps(old),
                        "newValue": json.dumps(new),
                    }
                ],
            }
        ],
    }
    row.update(record)
    return row


def _weakening(old: dict[str, Any], new: dict[str, Any]) -> tuple[str, list[str]] | None:
    return policy_weakening(_View(_update(old, new)))


@pytest.mark.parametrize(
    ("new", "text", "kinds"),
    [
        (_policy(state="enabledForReportingButNotEnforced"), "set to report-only", ["state"]),
        (_policy(state="disabled"), "turned off", ["state"]),
        (
            _with(_policy(), "grantControls", {"operator": "OR", "builtInControls": []}),
            "no longer requires MFA",
            ["grant"],
        ),
        (
            _with(_policy(), "conditions.users.includeUsers", ["33333333-aaaa-bbbb-cccc-000000000003"]),
            "no longer applies to all users",
            ["scope"],
        ),
        (
            _with(_policy(), "conditions.users.excludeUsers", [BREAK_GLASS, ATTACKER]),
            "now excludes 1 more user",
            ["exclusion"],
        ),
        (
            _with(_policy(), "conditions.locations.excludeLocations", ["loc-1", "loc-2"]),
            "now excludes 2 more locations",
            ["exclusion"],
        ),
    ],
)
def test_each_kind_of_weakening_is_described(new: dict[str, Any], text: str, kinds: list[str]) -> None:
    found = _weakening(_policy(), new)
    assert found is not None
    assert found[0] == text
    assert found[1] == kinds


def test_a_block_policy_that_stops_blocking_is_named() -> None:
    old = _policy(grantControls={"operator": "OR", "builtInControls": ["block"]})
    new = _policy(grantControls={"operator": "OR", "builtInControls": []})
    assert _weakening(old, new) == ("no longer blocks access", ["grant"])


def test_all_controls_to_any_one_control_is_weaker() -> None:
    old = _policy(grantControls={"operator": "AND", "builtInControls": ["mfa", "compliantDevice"]})
    new = _policy(grantControls={"operator": "OR", "builtInControls": ["mfa", "compliantDevice"]})
    assert _weakening(old, new) == ("now accepts any one of its grant controls instead of all", ["grant"])


def test_several_changes_are_listed_together() -> None:
    new = _with(_policy(state="enabledForReportingButNotEnforced"), "conditions.users.excludeGroups", ["g-1"])
    found = _weakening(_policy(), new)
    assert found == ("set to report-only; now excludes 1 more group", ["state", "exclusion"])


@pytest.mark.parametrize(
    ("old", "new"),
    [
        # Stronger or unchanged: nothing to report.
        (_policy(), _with(_policy(), "conditions.locations.includeLocations", ["All", "loc-9"])),
        (_policy(), _with(_policy(), "conditions.users.excludeUsers", [])),
        (_policy(), _policy(displayName="Require MFA for all staff")),
        (_policy(state="enabledForReportingButNotEnforced"), _policy(state="enabled")),
        # A policy that was not enforced before the change enforces nothing less after it.
        (_policy(state="enabledForReportingButNotEnforced"), _policy(state="disabled")),
        (_policy(state="disabled"), _with(_policy(state="disabled"), "conditions.users.excludeUsers", [ATTACKER])),
        # An authentication strength in place of plain MFA asks for as much or more.
        (
            _policy(),
            _with(
                _policy(),
                "grantControls",
                {"operator": "OR", "builtInControls": [], "authenticationStrength": {"id": "phishing-resistant"}},
            ),
        ),
    ],
)
def test_changes_that_do_not_weaken_an_enforced_policy_are_quiet(old: dict[str, Any], new: dict[str, Any]) -> None:
    assert _weakening(old, new) is None


def test_values_that_are_not_a_policy_are_ignored() -> None:
    row = _update(_policy(), _policy())
    row["targetResources"][0]["modifiedProperties"][0]["oldValue"] = "not json"
    assert policy_weakening(_View(row)) is None
    row["targetResources"][0]["modifiedProperties"][0]["oldValue"] = "{" + " " * 300_000 + "}"
    assert policy_weakening(_View(row)) is None


def test_unified_audit_log_modified_properties_are_read() -> None:
    record = {
        "Operation": "Update policy.",
        "ModifiedProperties": [
            {
                "Name": "ConditionalAccessPolicy",
                "OldValue": json.dumps(_policy()),
                "NewValue": json.dumps(_policy(state="disabled")),
            }
        ],
    }
    assert policy_weakening(_View(record)) == ("turned off", ["state"])


def _case(tmp_path: Path, rows: list[dict[str, Any]], with_snapshot: bool = False) -> CaseStore:
    store = CaseStore(tmp_path / "case.duckdb")
    if with_snapshot:
        state = tmp_path / "export" / "entra-state"
        state.mkdir(parents=True)
        (state / "conditionalAccessPolicies.json").write_text(json.dumps({"value": [_policy()]}), encoding="utf-8")
        ingest_paths(store, [state])
    audits = tmp_path / "export" / "entra-audit"
    audits.mkdir(parents=True)
    (audits / "directoryAudits.jsonl").write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    ingest_paths(store, [audits])
    return store


def test_a_weakened_policy_raises_an_alert_with_what_changed(tmp_path: Path) -> None:
    rows = [
        _update(_policy(), _policy(state="enabledForReportingButNotEnforced")),
        _update(
            _policy(),
            _with(_policy(), "conditions.users.excludeUsers", [BREAK_GLASS, ATTACKER]),
            activityDateTime="2026-12-06T19:10:00Z",
        ),
        # Failed updates changed nothing.
        _update(_policy(), _policy(state="disabled"), activityDateTime="2026-12-06T19:20:00Z", result="failure"),
        # A rename is not a weakening.
        _update(_policy(), _policy(displayName="Staff MFA"), activityDateTime="2026-12-06T19:30:00Z"),
    ]
    store = _case(tmp_path, rows, with_snapshot=True)
    _report, alerts = run_detections(store, packaged_rules_dir())
    found = sorted((a for a in alerts if a.analytic_id == "TW-CA-001"), key=lambda a: str(a.event_time))
    assert [a.severity for a in found] == ["high", "medium"]
    assert 'Conditional Access policy "Require MFA for staff" was weakened while enabled: set to report-only.' in (
        found[0].description
    )
    assert "now excludes 1 more user." in found[1].description
    # The snapshot's view of the policy is added, as for a deleted policy.
    assert "in the inventory snapshot of" in found[0].description
    assert found[0].techniques == ["T1556.009"]
    assert any(e.type == "user" and e.value == "ops@example.com" for e in found[0].entities)
    # The excluded account's id is not written anywhere in the case.
    stored = json.dumps(store.execute("SELECT * FROM events").fetchall(), default=str)
    stored += json.dumps(store.execute("SELECT * FROM alerts").fetchall(), default=str)
    assert ATTACKER not in stored
    store.close()


def test_sentinel_audit_logs_with_text_target_resources(tmp_path: Path) -> None:
    update = _update(_policy(), _policy(state="disabled"))
    row = {
        "TimeGenerated": "2026-12-06T19:05:00Z",
        "OperationName": "Update conditional access policy",
        "Category": "Policy",
        "Result": "success",
        "InitiatedBy": json.dumps(update["initiatedBy"]),
        "TargetResources": json.dumps(update["targetResources"]),
        "Type": "AuditLogs",
    }
    store = _case(tmp_path, [row])
    _report, alerts = run_detections(store, packaged_rules_dir())
    found = [a for a in alerts if a.analytic_id == "TW-CA-001"]
    assert len(found) == 1
    assert found[0].severity == "high"
    assert found[0].description.endswith("turned off.")
    store.close()
