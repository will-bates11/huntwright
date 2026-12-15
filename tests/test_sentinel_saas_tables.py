"""Sentinel's AWSCloudTrail, Okta and Google Workspace tables read like the vendors' own exports.

Each test writes one invented event twice, as the vendor writes it and as a Sentinel
table row, and checks that both give the same stored event.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.models import Event
from tracewright.store import CaseStore

WHEN = datetime(2026, 12, 7, 14, 30, 5)
ACCOUNT = "111122223333"
KEY = "AKIA" + "EXAMPLEKEY000002"
# Fields that name where a record came from rather than what it says.
_PROVENANCE = {"event_id", "content_hash", "ingested_at", "src_file", "src_line"}


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _stored(record: dict[str, Any]) -> dict[str, Any]:
    event = normalize(record, Path("export.json"), 1)
    assert isinstance(event, Event)
    return {key: value for key, value in vars(event).items() if key not in _PROVENANCE}


# AWS CloudTrail


def _trail(name: str, request: dict[str, Any], response: dict[str, Any] | None, mfa: str) -> dict[str, Any]:
    return {
        "eventVersion": "1.09",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": "AROAEXAMPLE:pat",
            "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/Ops/pat",
            "accountId": ACCOUNT,
            "accessKeyId": KEY,
            "sessionContext": {
                "sessionIssuer": {
                    "type": "Role",
                    "principalId": "AROAEXAMPLE",
                    "arn": f"arn:aws:iam::{ACCOUNT}:role/Ops",
                    "accountId": ACCOUNT,
                    "userName": "Ops",
                },
                "attributes": {"mfaAuthenticated": mfa},
            },
        },
        "eventTime": _iso(WHEN),
        "eventSource": "iam.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.21",
        "userAgent": "aws-cli/2.15.0",
        "requestParameters": request,
        "responseElements": response,
        "eventType": "AwsApiCall",
        "readOnly": False,
        "recipientAccountId": ACCOUNT,
    }


def _trail_row(native: dict[str, Any]) -> dict[str, Any]:
    identity = native["userIdentity"]
    issuer = identity["sessionContext"]["sessionIssuer"]
    return {
        "TenantId": "00000000-0000-0000-0000-000000000000",
        "Type": "AWSCloudTrail",
        "TimeGenerated": native["eventTime"],
        "EventVersion": native["eventVersion"],
        "EventSource": native["eventSource"],
        "EventName": native["eventName"],
        "AWSRegion": native["awsRegion"],
        "SourceIpAddress": native["sourceIPAddress"],
        "UserAgent": native["userAgent"],
        "EventTypeName": native["eventType"],
        "ReadOnly": native["readOnly"],
        "RecipientAccountId": native["recipientAccountId"],
        "UserIdentityType": identity["type"],
        "UserIdentityPrincipalid": identity["principalId"],
        "UserIdentityArn": identity["arn"],
        "UserIdentityAccountId": identity["accountId"],
        "UserIdentityAccessKeyId": identity["accessKeyId"],
        "SessionIssuerType": issuer.get("type"),
        "SessionIssuerPrincipalId": issuer.get("principalId"),
        "SessionIssuerArn": issuer.get("arn"),
        "SessionIssuerAccountId": issuer.get("accountId"),
        "SessionIssuerUserName": issuer.get("userName"),
        "SessionMfaAuthenticated": identity["sessionContext"]["attributes"]["mfaAuthenticated"] == "true",
        # Log Analytics keeps these as JSON text.
        "RequestParameters": json.dumps(native["requestParameters"]),
        "ResponseElements": json.dumps(native["responseElements"]) if native["responseElements"] else "",
        "ErrorCode": "",
    }


@pytest.mark.parametrize(
    ("name", "request_parameters", "response"),
    [
        ("CreateAccessKey", {"userName": "backup-svc"}, {"accessKey": {"userName": "backup-svc", "status": "Active"}}),
        ("AttachRolePolicy", {"roleName": "Ops", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, None),
    ],
)
def test_an_awscloudtrail_row_matches_the_cloudtrail_record(
    name: str, request_parameters: dict[str, Any], response: dict[str, Any] | None
) -> None:
    native = _trail(name, request_parameters, response, "false")
    assert _stored(_trail_row(native)) == _stored(native)


def test_an_awscloudtrail_row_without_its_type_column_is_still_read() -> None:
    native = _trail("CreateAccessKey", {"userName": "backup-svc"}, None, "true")
    row = _trail_row(native)
    del row["Type"]
    assert _stored(row) == _stored(native)


def test_request_text_that_is_not_json_is_dropped_not_fatal() -> None:
    row = _trail_row(_trail("CreateAccessKey", {"userName": "backup-svc"}, None, "false"))
    row["RequestParameters"] = '{"userName": '
    stored = _stored(row)
    assert stored["event_action"] == "CreateAccessKey" and stored["log_product"] == "aws"


# Okta


def _okta() -> dict[str, Any]:
    return {
        "uuid": "a1b2c3d4-0000-4000-8000-000000000001",
        "published": _iso(WHEN),
        "eventType": "user.session.start",
        "legacyEventType": "core.user_auth.login_failed",
        "displayMessage": "User login to Okta",
        "severity": "WARN",
        "version": "0",
        "actor": {"id": "00u1example", "type": "User", "alternateId": "pat@corp.example", "displayName": "Pat"},
        "client": {
            "ipAddress": "198.51.100.40",
            "zone": "null",
            "device": "Computer",
            "userAgent": {"rawUserAgent": "Mozilla/5.0 (X11; Linux x86_64)", "os": "Linux"},
            "geographicalContext": {"city": "Springfield", "state": "Illinois", "country": "United States"},
        },
        "outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
        "target": [
            {"id": "0oa1", "type": "AppInstance", "alternateId": "Okta Dashboard", "displayName": "Okta Dashboard"}
        ],
        "transaction": {"type": "WEB", "id": "Wexample1"},
        "debugContext": {
            "debugData": {"requestUri": "/api/v1/authn", "threatSuspected": "false", "behaviors": "{New IP=POSITIVE}"}
        },
        "authenticationContext": {"externalSessionId": "idxEXAMPLE1", "authenticationStep": 0},
        "securityContext": {"asOrg": "example isp", "isp": "example isp", "domain": "example.net", "isProxy": False},
    }


def _okta_system_logs_row(native: dict[str, Any]) -> dict[str, Any]:
    client = native["client"]
    geo = client["geographicalContext"]
    return {
        "Type": "OktaSystemLogs",
        "TimeGenerated": native["published"],
        "EventOriginalUid": native["uuid"],
        "EventOriginalType": native["eventType"],
        "LegacyEventType": native["legacyEventType"],
        "EventMessage": native["displayMessage"],
        "OriginalSeverity": native["severity"],
        "EventSeverity": "Low",
        "Version": native["version"],
        "ActorUserId": native["actor"]["id"],
        "OriginalUserType": native["actor"]["type"],
        "OriginalActorAlternateId": native["actor"]["alternateId"],
        "ActorUsername": native["actor"]["alternateId"],
        "ActorDisplayName": native["actor"]["displayName"],
        "ActorSessionId": native["authenticationContext"]["externalSessionId"],
        "AuthenticationContextAuthenticationStep": 0,
        "SrcIpAddr": client["ipAddress"],
        "SrcZone": client["zone"],
        "OriginalClientDevice": client["device"],
        "HttpUserAgent": client["userAgent"]["rawUserAgent"],
        "SrcDvcOs": client["userAgent"]["os"],
        "SrcGeoCity": geo["city"],
        "SrcGeoRegion": geo["state"],
        "SrcGeoCountry": geo["country"],
        "OriginalOutcomeResult": native["outcome"]["result"],
        "EventResult": "Failure",
        "EventOriginalResultDetails": native["outcome"]["reason"],
        "OriginalTarget": native["target"],
        "TransactionType": native["transaction"]["type"],
        "TransactionId": native["transaction"]["id"],
        "DebugData": native["debugContext"]["debugData"],
        "SecurityContextAsOrg": native["securityContext"]["asOrg"],
        "SrcIsp": native["securityContext"]["isp"],
        "SecurityContextDomain": native["securityContext"]["domain"],
        "SecurityContextIsProxy": False,
    }


def _okta_custom_log_row(native: dict[str, Any]) -> dict[str, Any]:
    client = native["client"]
    geo = client["geographicalContext"]
    debug = native["debugContext"]["debugData"]
    return {
        "Type": "Okta_CL",
        "TimeGenerated": "2026-12-07T14:31:00Z",
        "RawData": "",
        "uuid_g": native["uuid"],
        "published_t": native["published"],
        "eventType_s": native["eventType"],
        "legacyEventType_s": native["legacyEventType"],
        "displayMessage_s": native["displayMessage"],
        "severity_s": native["severity"],
        "version_s": native["version"],
        "actor_id_s": native["actor"]["id"],
        "actor_type_s": native["actor"]["type"],
        "actor_alternateId_s": native["actor"]["alternateId"],
        "actor_displayName_s": native["actor"]["displayName"],
        "client_ipAddress_s": client["ipAddress"],
        "client_zone_s": client["zone"],
        "client_device_s": client["device"],
        "client_userAgent_rawUserAgent_s": client["userAgent"]["rawUserAgent"],
        "client_userAgent_os_s": client["userAgent"]["os"],
        "client_geographicalContext_city_s": geo["city"],
        "client_geographicalContext_state_s": geo["state"],
        "client_geographicalContext_country_s": geo["country"],
        "outcome_result_s": native["outcome"]["result"],
        "outcome_reason_s": native["outcome"]["reason"],
        "target_s": json.dumps(native["target"]),
        "transaction_type_s": native["transaction"]["type"],
        "transaction_id_s": native["transaction"]["id"],
        "debugContext_debugData_requestUri_s": debug["requestUri"],
        "debugContext_debugData_threatSuspected_s": debug["threatSuspected"],
        "debugContext_debugData_behaviors_s": debug["behaviors"],
        "authenticationContext_externalSessionId_s": native["authenticationContext"]["externalSessionId"],
        "authenticationContext_authenticationStep_d": "0",
        "securityContext_asOrg_s": native["securityContext"]["asOrg"],
        "securityContext_isp_s": native["securityContext"]["isp"],
        "securityContext_domain_s": native["securityContext"]["domain"],
        "securityContext_isProxy_b": "false",
    }


def test_an_oktasystemlogs_row_matches_the_system_log_event() -> None:
    native = _okta()
    stored = _stored(_okta_system_logs_row(native))
    assert stored == _stored(native)
    assert (stored["event_category"], stored["event_outcome"], stored["user_name"]) == (
        "authentication",
        "failure",
        "pat@corp.example",
    )


def test_an_okta_cl_row_matches_the_system_log_event() -> None:
    native = _okta()
    assert _stored(_okta_custom_log_row(native)) == _stored(native)


# Google Workspace


def _workspace() -> dict[str, Any]:
    return {
        "kind": "admin#reports#activity",
        "id": {
            "time": _iso(WHEN),
            "uniqueQualifier": "-1234",
            "applicationName": "login",
            "customerId": "C0example",
        },
        "actor": {"callerType": "USER", "email": "pat@corp.example", "profileId": "1001"},
        "ipAddress": "192.0.2.77",
        "events": [
            {
                "type": "login",
                "name": "login_failure",
                "parameters": [
                    {"name": "login_type", "value": "google_password"},
                    {"name": "login_challenge_method", "multiValue": ["password"]},
                    {"name": "is_suspicious", "boolValue": True},
                ],
            }
        ],
    }


def test_a_googleworkspacereports_row_matches_the_reports_api_activity() -> None:
    native = _workspace()
    row = {
        "Type": "GoogleWorkspaceReports",
        "TimeGenerated": "2026-12-07T14:31:00Z",
        "Kind": native["kind"],
        # The table keeps the activity time as Unix seconds.
        "IdTime": str(int((WHEN - datetime(1970, 1, 1)).total_seconds())),
        "IdApplicationName": "login",
        "IdCustomerId": "C0example",
        "IdUniqueQualifier": "-1234",
        "ActorCallerType": "USER",
        "ActorEmail": "pat@corp.example",
        "ActorProfileId": "1001",
        "SrcIpAddr": "192.0.2.77",
        "EventType": "login",
        "EventName": "login_failure",
        "EventParameters": native["events"][0]["parameters"],
    }
    assert _stored(row) == _stored(native)


def test_an_older_workspace_table_row_matches_in_both_forms() -> None:
    native = _workspace()
    # As the older connector's function posted it: the activity beside the event's parameters.
    posted = {
        "kind": native["kind"],
        "id": native["id"],
        "actor": native["actor"],
        "ipAddress": native["ipAddress"],
        "event_type": "login",
        "event_name": "login_failure",
        "login_type": "google_password",
        "login_challenge_method": ["password"],
        "is_suspicious": True,
    }
    # As Log Analytics stored it, with a type suffix on each column.
    stored_row = {
        "Type": "GWorkspace_ReportsAPI_login_CL",
        "TimeGenerated": "2026-12-07T14:31:00Z",
        "kind_s": native["kind"],
        "id_time_t": native["id"]["time"],
        "id_uniqueQualifier_s": "-1234",
        "id_applicationName_s": "login",
        "id_customerId_s": "C0example",
        "actor_callerType_s": "USER",
        "actor_email_s": "pat@corp.example",
        "actor_profileId_s": "1001",
        "ipAddress_s": "192.0.2.77",
        "event_type_s": "login",
        "event_name_s": "login_failure",
        "login_type_s": "google_password",
        "login_challenge_method_s": '["password"]',
        "is_suspicious_b": "true",
    }
    expected = _stored(native)
    assert _stored(posted) == expected
    assert _stored(stored_row) == expected


def test_unrelated_records_with_similar_names_are_left_alone() -> None:
    assert _stored({"event_name": "deploy", "time": _iso(WHEN), "message": "ok"})["log_product"] != "google_workspace"
    row = {"Type": "SomeOther_CL", "TimeGenerated": _iso(WHEN), "event_name_s": "x", "id_time_t": _iso(WHEN)}
    assert _stored(row)["log_product"] != "google_workspace"


def test_detections_run_on_sentinel_rows(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    created = _trail("CreateAccessKey", {"userName": "backup-svc"}, {"accessKey": {"userName": "backup-svc"}}, "false")
    created["userIdentity"] = {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLE",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/mallory",
        "accountId": ACCOUNT,
        "accessKeyId": KEY,
        "userName": "mallory",
        "sessionContext": {"sessionIssuer": {}, "attributes": {"mfaAuthenticated": "false"}},
    }
    row = _trail_row(created | {"userIdentity": created["userIdentity"] | {"principalId": "AIDAEXAMPLE"}})
    row.update({"UserIdentityType": "IAMUser", "UserIdentityUserName": "mallory"})
    for key in ("SessionIssuerType", "SessionIssuerPrincipalId", "SessionIssuerArn", "SessionIssuerAccountId"):
        row.pop(key)
    row.pop("SessionIssuerUserName")
    (logs / "AWSCloudTrail.json").write_text(json.dumps(row) + "\n", encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [logs], workers=0)
        report, alerts = run_detections(store, packaged_rules_dir())
    assert report.rule_errors == []
    found = [alert for alert in alerts if alert.analytic_id == "TW-AWS-002"]
    assert found and {e.value for e in found[0].entities if e.type == "user"} == {"mallory"}
