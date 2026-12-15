"""Community Sigma rules for Entra ID, Azure activity and Okta logs, run on the shapes those
logs come in. Every record here is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0)
CODE = "Synth" + "Value9x"
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _sentinel_signin() -> dict:
    """A SigninLogs row as Sentinel exports it: flat, with DeviceDetail as a JSON string."""
    return {
        "TimeGenerated": _iso(T0),
        "Type": "SigninLogs",
        "OperationName": "Sign-in activity",
        "Category": "SignInLogs",
        "ResultType": "50126",
        "ResultDescription": "Invalid username or password",
        "UserPrincipalName": "jordan@corp.example",
        "IPAddress": "203.0.113.9",
        "AppDisplayName": "Azure Portal",
        "ClientAppUsed": "Browser",
        "AuthenticationRequirement": "singleFactorAuthentication",
        "ResourceDisplayName": "Windows Azure Service Management API",
        "RiskState": "atRisk",
        "Location": "US",
        "DeviceDetail": json.dumps({"deviceId": "", "trustType": "", "isCompliant": False}),
        "NetworkLocationDetails": "[]",
    }


def _graph_signin() -> dict:
    """A signIn resource as Microsoft Graph returns it: result, place and device nested."""
    return {
        "id": "graph-1",
        "createdDateTime": _iso(T0 + timedelta(minutes=1)),
        "userPrincipalName": "casey@corp.example",
        "appDisplayName": "Office 365",
        "ipAddress": "198.51.100.9",
        "clientAppUsed": "Browser",
        "conditionalAccessStatus": "failure",
        "status": {"errorCode": 53003, "failureReason": "Blocked by Conditional Access"},
        "location": {"city": "Springfield", "countryOrRegion": "DE"},
        "deviceDetail": {"deviceId": "dev-1", "trustType": "Azure AD joined", "isCompliant": True},
        "networkLocationDetails": [{"networkType": "trustedNamedLocation", "networkNames": ["HQ"]}],
    }


def _audit() -> dict:
    return {
        "TimeGenerated": _iso(T0 + timedelta(minutes=2)),
        "OperationName": "Add member to role",
        "Category": "RoleManagement",
        "Result": "success",
        "LoggedByService": "Core Directory",
        "InitiatedBy": {"user": {"userPrincipalName": "adm-casey@corp.example"}},
        "TargetResources": [
            {
                "type": "User",
                "userPrincipalName": "jordan@corp.example",
                "modifiedProperties": [
                    {"displayName": "Role.DisplayName", "newValue": '"Global Administrator"'},
                    {"displayName": "Role.TemplateId", "newValue": f'"{GLOBAL_ADMIN}"'},
                ],
            },
            {"type": "Role", "displayName": "Global Administrator"},
        ],
    }


def _directory(when: datetime, operation: str, actor: str, **fields: object) -> dict:
    return {
        "TimeGenerated": _iso(when),
        "OperationName": operation,
        "Category": "ApplicationManagement",
        "Result": "success",
        "LoggedByService": "Core Directory",
        "InitiatedBy": {"user": {"userPrincipalName": actor}},
        **fields,
    }


def _more_audits() -> list[dict]:
    at = T0 + timedelta(minutes=5)
    consent = [
        {"displayName": "ConsentContext.IsAdminConsent", "newValue": '"False"'},
        {"displayName": "ConsentAction.Permissions", "newValue": '"Scope: Mail.Read"'},
    ]
    secret = [
        {"displayName": "KeyDescription", "newValue": f'"[KeyIdentifier={CODE}]"'},
        {"displayName": "Included Updated Properties", "newValue": '"KeyDescription"'},
    ]
    return [
        _directory(
            at,
            "Consent to application",
            "bea@corp.example",
            TargetResources=[{"type": "ServicePrincipal", "displayName": "Sample App", "modifiedProperties": consent}],
        ),
        _directory(
            at + timedelta(minutes=1),
            "Consent to application",
            "cal@corp.example",
            Result="failure",
            ResultReason="Microsoft.online.Security.userConsentBlockedForRiskyAppsExceptions",
        ),
        _directory(
            at + timedelta(minutes=2),
            "Recover device local administrator password",
            "dee@corp.example",
            Category="Device",
            AdditionalDetails=[
                {"key": "additionalInfo", "value": "Successfully recovered local credential by device id"}
            ],
        ),
        _directory(
            at + timedelta(minutes=3),
            "Update application",
            "eli@corp.example",
            TargetResources=[{"type": "Application", "displayName": "Sample App", "modifiedProperties": secret}],
        ),
    ]


def _activity() -> dict:
    return {
        "TimeGenerated": _iso(T0 + timedelta(minutes=3)),
        "Type": "AzureActivity",
        "OperationNameValue": "MICROSOFT.COMPUTE/VIRTUALMACHINES/DELETE",
        "OperationName": "Delete Virtual Machine",
        "ActivityStatusValue": "Success",
        "CategoryValue": "Administrative",
        "Caller": "jordan@corp.example",
        "CallerIpAddress": "203.0.113.9",
        "ResourceId": "/SUBSCRIPTIONS/S1/RESOURCEGROUPS/RG/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/VM1",
    }


def _okta() -> dict:
    when = T0 + timedelta(minutes=4)
    return {
        "uuid": "okta-1",
        "published": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "eventType": "user.account.lock",
        "displayMessage": "Max sign in attempts exceeded",
        "severity": "WARN",
        "actor": {"id": "00u1", "type": "User", "alternateId": "jordan@corp.example", "displayName": "Person"},
        "client": {"ipAddress": "192.0.2.44", "userAgent": {"rawUserAgent": "Mozilla/5.0"}},
        "outcome": {"result": "FAILURE", "reason": "LOCKED_OUT"},
        "securityContext": {"isProxy": False},
        "debugContext": {
            "debugData": {
                "requestUri": f"/oauth2/v1/authorize?code={CODE}&state=s1#frag",
                "logOnlySecurityData": json.dumps({"risk": {"level": "HIGH"}}),
            }
        },
        "target": [
            {
                "id": "0oa1",
                "type": "AppInstance",
                "alternateId": "Okta Admin Console",
                "displayName": "Okta Admin Console",
            },
            {"id": "0pr1", "type": "Rule", "alternateId": "unknown", "displayName": "Default Rule"},
        ],
    }


def _risk_graph() -> dict:
    """A riskDetection resource as Microsoft Graph's Identity Protection API returns it."""
    return {
        "id": "risk-1",
        "riskEventType": "unlikelyTravel",
        "riskState": "atRisk",
        "riskLevel": "medium",
        "riskDetail": "none",
        "source": "IdentityProtection",
        "detectionTimingType": "offline",
        "activity": "signin",
        "tokenIssuerType": "AzureAD",
        "ipAddress": "203.0.113.9",
        "activityDateTime": _iso(T0 - timedelta(minutes=6)),
        "detectedDateTime": _iso(T0),
        "userPrincipalName": "jordan@corp.example",
        "location": {"city": "Springfield", "countryOrRegion": "US"},
    }


def _risk_sentinel() -> dict:
    """An AADUserRiskEvents row as Sentinel exports it."""
    return {
        "TimeGenerated": _iso(T0),
        "Type": "AADUserRiskEvents",
        "RiskEventType": "leakedCredentials",
        "RiskLevel": "high",
        "RiskState": "atRisk",
        "RiskDetail": "none",
        "DetectionTimingType": "offline",
        "Activity": "user",
        "UserPrincipalName": "casey@corp.example",
        "DetectedDateTime": _iso(T0),
        "ActivityDateTime": _iso(T0 - timedelta(minutes=16)),
    }


def _risk_diagnostic() -> dict:
    """A UserRiskEvents record from an Azure Monitor diagnostic export."""
    return {
        "time": _iso(T0 + timedelta(minutes=1)),
        "category": "UserRiskEvents",
        "operationName": "User Risk Detection",
        "properties": {**_risk_graph(), "riskEventType": "passwordSpray", "userPrincipalName": "dee@corp.example"},
    }


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("cloud")
    logs = root / "logs"
    _write(logs / "SigninLogs.json", [_sentinel_signin()])
    _write(logs / "graph-signins.json", [_graph_signin()])
    _write(logs / "AuditLogs.json", [_audit(), *_more_audits()])
    _write(logs / "AzureActivity.json", [_activity()])
    _write(logs / "okta-system-log.json", [_okta()])
    _write(logs / "graph-risk-detections.json", [_risk_graph()])
    _write(logs / "AADUserRiskEvents.json", [_risk_sentinel()])
    _write(logs / "insights-logs-userriskevents.json", [_risk_diagnostic()])
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, logsource: dict[str, str], detection: dict[str, object]) -> list[str]:
    raw = {"title": "cloud sample", "id": "tw-test-cloud", "level": "high", "logsource": logsource}
    raw["detection"] = {**detection, "condition": "selection"}
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT user_name FROM events_deduped WHERE {rule.where_sql} ORDER BY user_name", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def test_sentinel_sign_in_fields(store: CaseStore) -> None:
    signins = {"product": "azure", "service": "signinlogs"}
    selection = {
        "ResultType": 50126,
        "AuthenticationRequirement": "singleFactorAuthentication",
        "ResourceDisplayName": "Windows Azure Service Management API",
        "RiskState": "atRisk",
        "Location": "US",
        "DeviceDetail.isCompliant": "false",
        "ClientApp": "Browser",
    }
    assert _users(store, signins, {"selection": selection}) == ["jordan@corp.example"]


def test_graph_sign_in_fields_come_from_nested_objects(store: CaseStore) -> None:
    signins = {"product": "azure", "service": "signinlogs"}
    selection = {
        # Graph gives the error code as a number; it is stored as text like Sentinel's.
        "ResultType": "53003",
        "ResultDescription|contains": "Conditional Access",
        "Location": "DE",
        "DeviceDetail.trusttype": "Azure AD joined",
        "DeviceDetail.isCompliant": "true",
        "DeviceDetail.deviceId": "dev-1",
        "conditionalAccessStatus": "failure",
    }
    assert _users(store, signins, {"selection": selection}) == ["casey@corp.example"]


def test_audit_log_names(store: CaseStore) -> None:
    audits = {"product": "azure", "service": "auditlogs"}
    selection = {
        "properties.message": "Add member to role",
        "Category": "RoleManagement",
        "LoggedByService": "Core Directory",
    }
    assert _users(store, audits, {"selection": selection}) == ["adm-casey@corp.example"]
    assert _users(store, audits, {"selection": {"operationName": "Add member to role"}}) == ["adm-casey@corp.example"]


def test_audit_targets_and_kept_property_values(store: CaseStore) -> None:
    audits = {"product": "azure", "service": "auditlogs"}
    admin_role = {"operationName": "Add member to role", "properties.targetResources|contains": "Administrator"}
    assert _users(store, audits, {"selection": admin_role}) == ["adm-casey@corp.example"]
    by_template = {"Category": "RoleManagement", "TargetResources|contains": GLOBAL_ADMIN}
    assert _users(store, audits, {"selection": by_template}) == ["adm-casey@corp.example"]
    assert _users(store, audits, {"selection": {"targetResources.type": "ServicePrincipal"}}) == ["bea@corp.example"]
    assert _users(store, audits, {"selection": {"ConsentContext.IsAdminConsent": "false"}}) == ["bea@corp.example"]
    blocked = {"failure_status_reason": "Microsoft.online.Security.userConsentBlockedForRiskyAppsExceptions"}
    assert _users(store, audits, {"selection": blocked}) == ["cal@corp.example"]
    assert _users(store, audits, {"selection": {"properties.result": "failure"}}) == ["cal@corp.example"]
    laps = {
        "category": "Device",
        "activityType|contains": "Recover device local administrator password",
        "additionalDetails.additionalInfo|contains": "Successfully recovered local credential",
    }
    assert _users(store, audits, {"selection": laps}) == ["dee@corp.example"]
    # A property's name is matched, and Included Updated Properties lists names too.
    changed = {"TargetResources.modifiedProperties|contains": "KeyDescription"}
    assert _users(store, audits, {"selection": changed}) == ["eli@corp.example"]


def test_audit_property_values_not_listed_are_not_stored(store: CaseStore) -> None:
    # KeyDescription and similar values can hold credential material, so only the values
    # of role, consent and MFA requirement properties are kept.
    rows = store.execute("SELECT extra FROM events WHERE lower(log_service) = 'auditlogs'").fetchall()
    assert rows
    assert all(CODE not in str(row[0]) for row in rows)
    assert "Scope: Mail.Read" not in " ".join(str(row[0]) for row in rows)


def test_activity_log_operation_is_the_provider_path(store: CaseStore) -> None:
    activity = {"product": "azure", "service": "activitylogs"}
    selection = {"operationName": "MICROSOFT.COMPUTE/VIRTUALMACHINES/DELETE", "callerIpAddress": "203.0.113.9"}
    assert _users(store, activity, {"selection": selection}) == ["jordan@corp.example"]


def test_azure_product_covers_entra_and_azure_logs(store: CaseStore) -> None:
    raw = {
        "title": "azure product",
        "logsource": {"product": "azure"},
        "detection": {"selection": {"Username|endswith": "@corp.example"}, "condition": "selection"},
    }
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT DISTINCT log_product, log_service FROM events_deduped WHERE {rule.where_sql} ORDER BY 1, 2",
        rule.params,
    ).fetchall()
    assert rows == [
        ("azure", "activitylogs"),
        ("entra", "auditlogs"),
        ("entra", "riskdetection"),
        ("entra", "signinlogs"),
    ]


def test_risk_detections_from_every_export(store: CaseStore) -> None:
    risk = {"product": "azure", "service": "riskdetection"}
    expected = {
        "unlikelyTravel": ["jordan@corp.example"],
        "leakedCredentials": ["casey@corp.example"],
        "passwordSpray": ["dee@corp.example"],
    }
    for kind, users in expected.items():
        assert _users(store, risk, {"selection": {"riskEventType": kind}}) == users
    detail = {"riskLevel": "medium", "detectionTimingType": "offline", "tokenIssuerType": "AzureAD"}
    assert _users(store, risk, {"selection": detail}) == ["dee@corp.example", "jordan@corp.example"]


def test_risk_detections_are_not_sign_ins(store: CaseStore) -> None:
    # A risk detection names a user and often an address, but it is not a logon, so it must
    # not reach rules or analytics that read sign-in logs.
    signins = {"product": "azure", "service": "signinlogs"}
    assert "dee@corp.example" not in _users(store, signins, {"selection": {"Username|endswith": "@corp.example"}})
    count = store.execute(
        "SELECT count(*) FROM events_deduped WHERE log_service = 'riskdetection' AND log_product = 'entra'"
    ).fetchone()
    assert count == (3,)


def test_pim_alert_rules_are_refused() -> None:
    raw = {
        "title": "pim",
        "logsource": {"product": "azure", "service": "pim"},
        "detection": {"selection": {"riskEventType": "staleSignInAlertIncident"}, "condition": "selection"},
    }
    with pytest.raises(RuleError, match="unsupported log source"):
        compile_rule(raw)


def test_okta_system_log_paths(store: CaseStore) -> None:
    okta = {"product": "okta", "service": "okta"}
    selection = {
        "eventType": "user.account.lock",
        "outcome.result": "FAILURE",
        "outcome.reason": "LOCKED_OUT",
        "actor.alternateId": "jordan@corp.example",
        "client.ipAddress": "192.0.2.44",
        "debugContext.debugData.requestUri": "/oauth2/v1/authorize",
        "debugContext.debugData.logOnlySecurityData|contains": "HIGH",
    }
    assert _users(store, okta, {"selection": selection}) == ["jordan@corp.example"]


def test_sign_in_network_and_unknown_device(store: CaseStore) -> None:
    signins = {"product": "azure", "service": "signinlogs"}
    unknown = {"NetworkLocationDetails": "[]", "DeviceDetail.deviceId": ""}
    assert _users(store, signins, {"selection": unknown}) == ["jordan@corp.example"]
    trusted = {"NetworkLocationDetails|contains": "trustedNamedLocation"}
    assert _users(store, signins, {"selection": trusted}) == ["casey@corp.example"]


@pytest.mark.parametrize(
    ("selection", "matches"),
    [
        ({"target.displayName": "Okta Admin Console"}, True),
        ({"target.displayName": "Default Rule"}, True),
        ({"target.displayName|all": ["Okta Admin Console", "Default Rule"]}, True),
        ({"target.displayName|all": ["Okta Admin Console", "Other App"]}, False),
        ({"target.displayName": "Okta"}, False),
        ({"target.displayName|contains": "admin con"}, True),
        ({"target.displayName": ["Other App", "Default Rule"]}, True),
    ],
)
def test_okta_target_list_matches_any_item(store: CaseStore, selection: dict, matches: bool) -> None:
    okta = {"product": "okta", "service": "okta"}
    expected = ["jordan@corp.example"] if matches else []
    assert _users(store, okta, {"selection": {"eventType": "user.account.lock", **selection}}) == expected


def test_okta_target_list_under_not(store: CaseStore) -> None:
    raw = {
        "title": "okta filter",
        "logsource": {"product": "okta"},
        "detection": {
            "selection": {"eventType": "user.account.lock"},
            "filter": {"target.displayName": "Other App"},
            "busy": {"target.displayName": "Okta Admin Console"},
            "condition": "selection and not filter",
        },
    }
    rule = compile_rule(raw)
    rows = store.execute(f"SELECT count(*) FROM events_deduped WHERE {rule.where_sql}", rule.params).fetchone()
    assert rows is not None and rows[0] == 1
    raw["detection"]["condition"] = "selection and not busy"  # type: ignore[index]
    rule = compile_rule(raw)
    rows = store.execute(f"SELECT count(*) FROM events_deduped WHERE {rule.where_sql}", rule.params).fetchone()
    assert rows is not None and rows[0] == 0


def test_okta_target_list_refuses_modifiers_it_cannot_apply() -> None:
    for key, value in (("target.displayName|exists", True), ("target.displayName|cidr", "192.0.2.0/24")):
        raw = {
            "title": "okta list",
            "logsource": {"product": "okta"},
            "detection": {"selection": {key: value}, "condition": "selection"},
        }
        with pytest.raises(RuleError, match="holds a list"):
            compile_rule(raw)


def test_okta_request_query_is_not_stored(store: CaseStore) -> None:
    # A query string can carry an authorization code or token, so only the path is kept.
    row = store.execute("SELECT extra FROM events WHERE lower(log_product) = 'okta'").fetchone()
    assert row is not None
    assert CODE not in str(row[0])
    assert json.loads(row[0])["requestUri"] == "/oauth2/v1/authorize"


@pytest.mark.parametrize(
    ("uri", "kept"),
    [
        (f"/signin/reset-password/{CODE}x7Kq2", "/signin/reset-password/{token}"),
        (f"/welcome/{CODE}Ab12Cd34?fromURI=%2Fapp", "/welcome/{token}"),
        ("/api/v1/users/00u1a2b3c4d5e6f7g8h9/lifecycle/deactivate", "/api/v1/users/{token}/lifecycle/deactivate"),
        ("/admin/access/api/tokens", "/admin/access/api/tokens"),
    ],
)
def test_okta_request_path_masks_tokens(uri: str, kept: str) -> None:
    # Reset and activation links carry their token in the path, not only in the query.
    record = _okta()
    record["debugContext"] = {"debugData": {"requestUri": uri}}
    event = normalize(record, Path("okta.json"), 1)
    assert event is not None and event.extra is not None
    assert json.loads(event.extra)["requestUri"] == kept
    assert CODE not in event.extra


def test_product_names_do_not_apply_to_other_logs() -> None:
    # Okta's and Azure's own field names mean nothing to a rule for another product, so a
    # rule that checks only those names cannot run there.
    for field in ("outcome.result", "debugContext.debugData.requestUri", "AuthenticationRequirement"):
        raw = {
            "title": "other product",
            "logsource": {"product": "linux"},
            "detection": {"selection": {field: "x"}, "condition": "selection"},
        }
        with pytest.raises(RuleError):
            compile_rule(raw)
