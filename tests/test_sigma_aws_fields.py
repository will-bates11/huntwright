"""Community Sigma rules for CloudTrail that check request and response details, run on
CloudTrail records. Every record here is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0)
ACCOUNT = "111122223333"
SECRET = "Synth" + "Value9x"


def _record(minute: int, user: str, source: str, name: str, **fields: object) -> dict:
    return {
        "eventVersion": "1.09",
        "eventTime": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.9",
        "userAgent": "aws-cli/2.15.0",
        "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
        "userIdentity": {
            "type": "IAMUser",
            "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
            "accountId": ACCOUNT,
            "userName": user,
        },
        **fields,
    }


def _records() -> list[dict]:
    return [
        _record(
            0,
            "alex",
            "guardduty.amazonaws.com",
            "UpdateDetector",
            requestParameters={"detectorId": "d1", "enable": False},
        ),
        _record(
            1,
            "blair",
            "guardduty.amazonaws.com",
            "UpdateDetector",
            requestParameters={"detectorId": "d1", "enable": True},
        ),
        _record(
            2,
            "casey",
            "s3.amazonaws.com",
            "PutBucketPublicAccessBlock",
            requestParameters={
                "bucketName": "corp-example-logs",
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": False,
                },
            },
        ),
        _record(
            3,
            "dee",
            "s3.amazonaws.com",
            "PutBucketVersioning",
            requestParameters={"bucketName": "corp-example-logs", "VersioningConfiguration": {"Status": "Suspended"}},
        ),
        _record(
            4,
            "erin",
            "ec2.amazonaws.com",
            "ModifyInstanceAttribute",
            requestParameters={"instanceId": "i-0abc", "attribute": "userData", "userData": SECRET},
        ),
        _record(
            5,
            "finn",
            "lambda.amazonaws.com",
            "UpdateFunctionConfiguration20150331v2",
            requestParameters={"functionName": "ingest", "layers": [f"arn:aws:lambda:us-east-1:{ACCOUNT}:layer:x:1"]},
        ),
        _record(
            6,
            "gale",
            "ecs.amazonaws.com",
            "RegisterTaskDefinition",
            requestParameters={
                "family": "probe",
                "containerDefinitions": [
                    {
                        "name": "probe",
                        "command": ["sh", "-c", "curl 169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"],
                        "environment": [{"name": "TOKEN", "value": SECRET}],
                    }
                ],
            },
        ),
        _record(
            7,
            "hale",
            "rds.amazonaws.com",
            "ModifyDBInstance",
            requestParameters={"dBInstanceIdentifier": "db1", "masterUserPassword": SECRET},
            responseElements={"dBInstanceIdentifier": "db1", "pendingModifiedValues": {"masterUserPassword": SECRET}},
        ),
        _record(
            8,
            "ivy",
            "rds.amazonaws.com",
            "RestoreDBInstanceFromDBSnapshot",
            responseElements={"dBInstanceIdentifier": "db2", "publiclyAccessible": True},
        ),
        _record(
            9,
            "jo",
            "signin.amazonaws.com",
            "ConsoleLogin",
            additionalEventData={"MFAUsed": "No"},
            responseElements={"ConsoleLogin": "Success"},
            eventType="AwsConsoleSignIn",
        ),
        _record(
            10,
            "kai",
            "signin.amazonaws.com",
            "ConsoleLogin",
            errorMessage="Failed authentication",
            responseElements={"ConsoleLogin": "Failure"},
            eventType="AwsConsoleSignIn",
        ),
        _record(
            11,
            "lee",
            "iam.amazonaws.com",
            "DeleteSAMLProvider",
            requestParameters={"sAMLProviderArn": f"arn:aws:iam::{ACCOUNT}:saml-provider/corp"},
            userIdentity={
                "type": "AssumedRole",
                "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/admin/lee",
                "accountId": ACCOUNT,
                "sessionContext": {"sessionIssuer": {"type": "Role", "userName": "admin"}},
            },
        ),
        _record(
            12,
            "mo",
            "ec2.amazonaws.com",
            "CreateInstanceExportTask",
            responseElements={"exportTask": {"exportTaskId": "export-i-1", "state": "active"}},
        ),
        _record(
            13,
            "ned",
            "ec2.amazonaws.com",
            "CreateInstanceExportTask",
            errorCode="InvalidParameter",
            errorMessage="The instance cannot be exported",
        ),
    ]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("aws")
    logs = root / "logs"
    logs.mkdir()
    (logs / "cloudtrail.json").write_text(json.dumps({"Records": _records()}), encoding="utf-8")
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, detection: dict[str, object]) -> list[str]:
    raw = {"title": "aws sample", "id": "tw-test-aws", "level": "high"}
    raw["logsource"] = {"product": "aws", "service": "cloudtrail"}
    raw["detection"] = detection
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT user_name FROM events_deduped WHERE {rule.where_sql} ORDER BY user_name", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def _select(selection: dict[str, object]) -> dict[str, object]:
    return {"selection": selection, "condition": "selection"}


def test_request_flags(store: CaseStore) -> None:
    assert _users(store, _select({"eventName": "UpdateDetector", "requestParameters.enable": "false"})) == ["alex"]
    weakened = {"requestParameters.PublicAccessBlockConfiguration.RestrictPublicBuckets": "false"}
    assert _users(store, _select(weakened)) == ["casey"]
    kept = {"requestParameters.PublicAccessBlockConfiguration.BlockPublicAcls": "false"}
    assert _users(store, _select(kept)) == []


def test_bare_request_parameters_hold_kept_values(store: CaseStore) -> None:
    assert _users(store, _select({"requestParameters|contains": "Suspended"})) == ["dee"]
    # User data and environment values are not kept, so a rule cannot find them.
    assert _users(store, _select({"requestParameters|contains": SECRET})) == []


def test_attribute_layers_and_container_commands(store: CaseStore) -> None:
    assert _users(store, _select({"requestParameters.attribute": "userData"})) == ["erin"]
    assert _users(store, _select({"requestParameters.layers|contains": "*"})) == ["finn"]
    command = {"requestParameters.containerDefinitions.command|contains": "$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"}
    assert _users(store, _select(command)) == ["gale"]


def test_response_values(store: CaseStore) -> None:
    password = {
        "eventName": "ModifyDBInstance",
        "responseElements.pendingModifiedValues.masterUserPassword|contains": "*",
    }
    assert _users(store, _select(password)) == ["hale"]
    assert _users(store, _select({"responseElements.publiclyAccessible": "true"})) == ["ivy"]
    assert _users(store, _select({"responseElements|contains": "Failure"})) == ["kai"]


def test_console_sign_ins(store: CaseStore) -> None:
    no_mfa = {
        "eventName": "ConsoleLogin",
        "additionalEventData.MFAUsed": "NO",
        "responseElements.ConsoleLogin": "Success",
    }
    assert _users(store, _select(no_mfa)) == ["jo"]
    failed = {"eventName": "ConsoleLogin", "errorMessage": "Failed authentication"}
    assert _users(store, _select(failed)) == ["kai"]
    console = {"selection": {"eventType": "AwsConsoleSignIn"}, "condition": "selection"}
    assert _users(store, console) == ["jo", "kai"]


def test_outcome_and_session_issuer(store: CaseStore) -> None:
    saml = {"eventName": "DeleteSAMLProvider", "status": "success"}
    assert _users(store, _select(saml)) == ["admin/lee"]
    issuer = {"userIdentity.type": "AssumedRole", "userIdentity.sessionContext.sessionIssuer.type": "Role"}
    assert _users(store, _select(issuer)) == ["admin/lee"]


def test_secrets_are_not_stored(store: CaseStore) -> None:
    rows = store.execute("SELECT extra, message FROM events").fetchall()
    assert rows
    assert all(SECRET not in str(row) for row in rows)


def test_password_in_a_container_command_is_redacted() -> None:
    record = _record(
        0,
        "gale",
        "ecs.amazonaws.com",
        "RegisterTaskDefinition",
        requestParameters={"containerDefinitions": [{"command": ["mysql", "-u", "admin", f"--password={SECRET}"]}]},
    )
    event = normalize(record, Path("cloudtrail.json"), 1)
    assert event is not None and event.extra is not None
    assert "mysql" in json.loads(event.extra)["containerCommands"]
    assert SECRET not in event.extra


def test_wildcard_only_values_need_a_value(store: CaseStore) -> None:
    # SigmaHQ's VM export rule: an export with no error message, no error code and no
    # failure in the response. '*' asks for any value, so a missing field does not match.
    detection = {
        "selection": {"eventName": "CreateInstanceExportTask", "eventSource": "ec2.amazonaws.com"},
        "filter1": {"errorMessage|contains": "*"},
        "filter2": {"errorCode|contains": "*"},
        "filter3": {"responseElements|contains": "Failure"},
        "condition": "selection and not 1 of filter*",
    }
    assert _users(store, detection) == ["mo"]
    assert _users(store, _select({"eventName": "CreateInstanceExportTask", "errorCode": "*"})) == ["ned"]
