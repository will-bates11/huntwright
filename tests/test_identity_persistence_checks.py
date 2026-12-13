"""New MFA methods, sign-ins that alternate between networks, bursts of new service
principals, and applications that ask for privileged permissions.

Each attack has a benign look-alike that must stay quiet. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore
from tracewright.tuning import parse_tuning

DAY = datetime(2026, 12, 7, 0, 0, 0)
GRAPH = "00000003-0000-0000-c000-000000000000"
EXCHANGE = "00000002-0000-0ff1-ce00-000000000000"
ROLE_MANAGEMENT = "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"
APP_READWRITE = "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9"
MAIL_READ = "810c84a8-4a9e-49e6-bf7d-12d183f40d01"
FULL_ACCESS = "dc890d15-9560-4a4c-9b7f-a736ec74ec40"
UNLISTED = "00000000-0000-4000-8000-0000000000ff"
PREFIX = "Requested application permissions added: "


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _signin(when: datetime, upn: str, ip: str, code: str = "0") -> dict:
    return {
        "TimeGenerated": _iso(when),
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "ResultType": code,
        "UserPrincipalName": upn,
        "IPAddress": ip,
        "AppDisplayName": "Office 365",
    }


def _audit(
    when: datetime,
    operation: str,
    actor: str,
    target: str,
    *,
    app_actor: bool = False,
    result: str = "success",
    category: str = "ApplicationManagement",
) -> dict:
    initiated = {"app": {"displayName": actor}} if app_actor else {"user": {"userPrincipalName": actor}}
    return {
        "TimeGenerated": _iso(when),
        "OperationName": operation,
        "Category": category,
        "Result": result,
        "LoggedByService": "Core Directory",
        "InitiatedBy": initiated,
        "TargetResources": [{"type": "ServicePrincipal", "displayName": target}],
    }


def _directory_access(*roles: tuple[str, str, bool]) -> str:
    """A RequiredResourceAccess value as the directory writes it into the audit log."""
    resources: dict[str, list[dict]] = {}
    for app, role, application in roles:
        resources.setdefault(app, []).append(
            {"EntitlementId": role, "DirectAccessGrant": application, "ImpersonationAccessGrants": []}
        )
    return json.dumps(
        [
            {"ResourceAppId": app, "RequiredAppPermissions": entries, "EncodingVersion": 1}
            for app, entries in resources.items()
        ]
    )


def _graph_access(*roles: tuple[str, str, str]) -> str:
    """A RequiredResourceAccess value in Microsoft Graph's shape."""
    return json.dumps(
        [{"resourceAppId": app, "resourceAccess": [{"id": role, "type": kind}]} for app, role, kind in roles]
    )


def _ual_update(when: datetime, new: str, old: str = "[]") -> dict:
    return {
        "CreationTime": when.strftime("%Y-%m-%dT%H:%M:%S"),
        "Id": f"ual-{when.timestamp()}",
        "Operation": "Update application.",
        "RecordType": 8,
        "ResultStatus": "Success",
        "Workload": "AzureActiveDirectory",
        "UserId": "owner@example.test",
        "ObjectId": "reporting",
        "ModifiedProperties": [{"Name": "RequiredResourceAccess", "NewValue": new, "OldValue": old}],
    }


def _resource(record: dict) -> str:
    event = normalize(record, Path("audit.json"), 1)
    assert event is not None
    return event.target_resource or ""


# Normalizing application permission requests


def test_added_privileged_application_permissions_are_named() -> None:
    new = _directory_access((GRAPH, ROLE_MANAGEMENT, True), (GRAPH, APP_READWRITE, True), (EXCHANGE, FULL_ACCESS, True))
    assert _resource(_ual_update(DAY, new)) == (
        PREFIX + "Application.ReadWrite.All, RoleManagement.ReadWrite.Directory, full_access_as_app"
    )


def test_permissions_already_requested_are_not_named_again() -> None:
    old = _directory_access((GRAPH, ROLE_MANAGEMENT, True))
    new = _directory_access((GRAPH, ROLE_MANAGEMENT, True), (GRAPH, MAIL_READ, True))
    assert _resource(_ual_update(DAY, new, old)) == PREFIX + "Mail.Read"
    assert not _resource(_ual_update(DAY, old, old)).startswith(PREFIX)


def test_delegated_and_unlisted_permissions_are_not_named() -> None:
    delegated = _directory_access((GRAPH, ROLE_MANAGEMENT, False))
    unlisted = _directory_access((GRAPH, UNLISTED, True))
    wrong_resource = _directory_access((EXCHANGE, ROLE_MANAGEMENT, True))
    for value in (delegated, unlisted, wrong_resource):
        assert not _resource(_ual_update(DAY, value)).startswith(PREFIX)


def test_graph_shaped_values_in_entra_audit_records() -> None:
    record = _audit(DAY, "Update application", "owner@example.test", "reporting")
    record["TargetResources"][0]["modifiedProperties"] = [
        {
            "displayName": "RequiredResourceAccess",
            "oldValue": _graph_access((GRAPH, MAIL_READ, "Scope")),
            "newValue": _graph_access((GRAPH, MAIL_READ, "Scope"), (GRAPH, MAIL_READ, "Role")),
        }
    ]
    assert _resource(record) == PREFIX + "Mail.Read"


@pytest.mark.parametrize(
    "value",
    [
        "[{not json",
        '{"ResourceAppId": "x"}',
        '[1, null, "text", {"ResourceAppId": 5, "RequiredAppPermissions": "no"}]',
        "[" + ",".join([_directory_access((GRAPH, ROLE_MANAGEMENT, True))[1:-1]] * 2000) + "]",
    ],
)
def test_malformed_or_oversized_values_are_ignored(value: str) -> None:
    assert not _resource(_ual_update(DAY, value)).startswith(PREFIX)


# Detection


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> Path:
    logs = tmp_path_factory.mktemp("logs")
    when = DAY + timedelta(days=4, hours=10)
    signins: list[dict] = []
    for day in range(4):
        # A split-tunnel VPN user signs in from two networks every day.
        start = DAY + timedelta(days=day, hours=9)
        signins.append(_signin(start, "vpn@example.test", "203.0.113.50"))
        signins.append(_signin(start + timedelta(hours=1), "vpn@example.test", "198.51.100.50"))

    def back_and_forth(upn: str, first: str, second: str, code: str = "0") -> None:
        signins.append(_signin(when, upn, first, code))
        signins.append(_signin(when + timedelta(minutes=2), upn, second))
        signins.append(_signin(when + timedelta(minutes=4), upn, first))

    back_and_forth("thief@example.test", "203.0.113.10", "198.51.100.10")
    # The user's own sign-in stops at MFA while the replayed token succeeds elsewhere.
    back_and_forth("prompted@example.test", "203.0.113.11", "198.51.100.11", "500121")
    back_and_forth("dual@example.test", "203.0.113.12", "2001:db8:5::1")
    back_and_forth("provider@example.test", "203.0.113.13", "203.0.200.13")
    back_and_forth("office@example.test", "10.1.2.3", "198.51.100.14")
    back_and_forth("vpn@example.test", "203.0.113.50", "198.51.100.50")
    # Slow alternation, more than 10 minutes apart, is a person moving between places.
    for index, ip in enumerate(("203.0.113.15", "198.51.100.15", "203.0.113.15")):
        signins.append(_signin(when + timedelta(minutes=30 * index), "commuter@example.test", ip))
    # One move that stays put.
    signins.append(_signin(when, "mover@example.test", "203.0.113.16"))
    signins.append(_signin(when + timedelta(minutes=3), "mover@example.test", "198.51.100.16"))
    signins.append(_signin(when + timedelta(minutes=6), "mover@example.test", "198.51.100.16"))
    _write(logs / "SigninLogs.jsonl", signins)

    audit: list[dict] = []

    def created(actor: str, count: int, operation: str = "Add service principal", **kwargs: object) -> None:
        for index in range(count):
            moment = when + timedelta(seconds=20 * index)
            audit.append(_audit(moment, operation, actor, f"{actor.split('@')[0]}-sp{index}", **kwargs))  # type: ignore[arg-type]

    created("intruder@example.test", 6)
    created("legacy-app", 5, app_actor=True)
    created("builder@example.test", 4)
    created("rotator@example.test", 6, "Add service principal credentials")
    created("blocked@example.test", 6, result="failure")
    audit.append(
        _audit(
            when,
            "User registered security info",
            "newphone@example.test",
            "newphone@example.test",
            category="UserManagement",
        )
    )
    audit.append(
        _audit(
            when,
            "User registered security info",
            "typo@example.test",
            "typo@example.test",
            category="UserManagement",
            result="failure",
        )
    )
    _write(logs / "AuditLogs.jsonl", audit)

    _write(
        logs / "ual.jsonl",
        [
            _ual_update(when, _directory_access((GRAPH, ROLE_MANAGEMENT, True))),
            _ual_update(when + timedelta(minutes=1), _directory_access((GRAPH, UNLISTED, True))),
        ],
    )

    path = tmp_path_factory.mktemp("case") / "case.duckdb"
    store = CaseStore(path)
    ingest_paths(store, [logs])
    store.close()
    return path


def _detect(path: Path, tuning: dict | None = None) -> list[StoredAlert]:
    store = CaseStore(path)
    try:
        report, alerts = run_detections(store, packaged_rules_dir(), parse_tuning(tuning) if tuning else None)
    finally:
        store.close()
    assert report.rule_errors == []
    return alerts


@pytest.fixture(scope="module")
def detected(case: Path) -> list[StoredAlert]:
    return _detect(case)


def _by(alerts: list[StoredAlert], analytic: str) -> list[StoredAlert]:
    return [alert for alert in alerts if alert.analytic_id == analytic]


def _users(alerts: list[StoredAlert], analytic: str) -> dict[str, str]:
    return {
        entity.value.lower(): alert.severity
        for alert in _by(alerts, analytic)
        for entity in alert.entities
        if entity.type == "user"
    }


def test_alternating_networks_alert(detected: list[StoredAlert]) -> None:
    assert set(_users(detected, "TW-SESSION-001")) == {"thief@example.test", "prompted@example.test"}
    alert = next(a for a in _by(detected, "TW-SESSION-001") if "thief" in a.description)
    assert {e.value for e in alert.entities if e.type == "ip"} == {"203.0.113.10", "198.51.100.10"}
    assert alert.severity == "medium"


def test_service_principal_burst(detected: list[StoredAlert]) -> None:
    assert _users(detected, "TW-SPN-002") == {"intruder@example.test": "high", "legacy-app": "medium"}


def test_service_principal_threshold_can_be_tuned(case: Path) -> None:
    alerts = _detect(case, {"thresholds": {"TW-SPN-002": 6}})
    assert _users(alerts, "TW-SPN-002") == {"intruder@example.test": "high"}


def test_new_mfa_method_alerts_only_on_success(detected: list[StoredAlert]) -> None:
    alerts = _by(detected, "sigma:tw-mfa-method-registered")
    assert len(alerts) == 1
    assert "newphone" in json.dumps([e.value for e in alerts[0].entities])


def test_privileged_permission_request_alerts(detected: list[StoredAlert]) -> None:
    alerts = _by(detected, "sigma:tw-app-permission-requested")
    assert len(alerts) == 1
    assert alerts[0].evidence_count == 1
