"""AWS CloudTrail, Okta System Log and Google Workspace records, and the checks on them.

Each attack has a benign look-alike that must stay quiet. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import pytest

from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.read import iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.models import Event
from tracewright.redact import fingerprint
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 0, 0, 0)
ACCOUNT = "111122223333"
LONG_KEY = "AKIA" + "EXAMPLEKEY000001"
TEMP_KEY = "ASIA" + "EXAMPLESESSION01"
ADMIN_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
SCOPED_POLICY = json.dumps(
    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
)


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _event(record: dict, name: str = "log.json") -> Event:
    event = normalize(record, Path(name), 1)
    assert event is not None
    return event


# AWS CloudTrail records


def _iam_user(name: str, key: str = LONG_KEY) -> dict:
    return {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLE",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "userName": name,
    }


def _role(role: str, session: str) -> dict:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}",
        "accountId": ACCOUNT,
        "accessKeyId": TEMP_KEY,
        "sessionContext": {"attributes": {"mfaAuthenticated": "false"}},
    }


ROOT = {"type": "Root", "arn": f"arn:aws:iam::{ACCOUNT}:root", "accountId": ACCOUNT, "accessKeyId": ""}


def _trail(
    when: datetime,
    name: str,
    identity: dict,
    *,
    source: str = "iam.amazonaws.com",
    ip: str = "203.0.113.20",
    request: dict | None = None,
    response: dict | None = None,
    error: str | None = None,
    additional: dict | None = None,
) -> dict:
    record: dict = {
        "eventVersion": "1.08",
        "userIdentity": identity,
        "eventTime": _iso(when),
        "eventSource": source,
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2.15.0",
        "requestParameters": request,
        "responseElements": response,
        "eventType": "AwsApiCall",
        "readOnly": False,
        "recipientAccountId": ACCOUNT,
    }
    if error:
        record["errorCode"] = error
        record["errorMessage"] = "not authorized"
    if additional:
        record["additionalEventData"] = additional
    return record


def _console(when: datetime, identity: dict, result: str, mfa: str, ip: str = "203.0.113.30") -> dict:
    return _trail(
        when,
        "ConsoleLogin",
        identity,
        source="signin.amazonaws.com",
        ip=ip,
        response={"ConsoleLogin": result},
        additional={"MFAUsed": mfa, "MobileVersion": "No"},
    )


def test_cloudtrail_call_is_mapped() -> None:
    record = _trail(
        DAY,
        "CreateAccessKey",
        _iam_user("admin"),
        request={"userName": "service-user"},
        # CloudTrail never logs the secret, but nothing from the response is copied anyway.
        response={"accessKey": {"accessKeyId": "AKIA" + "EXAMPLEKEY000002", "secretAccessKey": "s3cr3t-value"}},
    )
    event = _event(record)
    assert (event.log_product, event.log_service, event.event_provider) == ("aws", "cloudtrail", "aws")
    assert (event.event_category, event.event_action, event.event_outcome) == ("iam", "CreateAccessKey", "success")
    assert (event.user_name, event.target_user_name) == ("admin", "service-user")
    assert event.user_id == f"arn:aws:iam::{ACCOUNT}:user/admin"
    assert (event.cloud_account_id, event.cloud_region, event.cloud_service) == (
        ACCOUNT,
        "us-east-1",
        "iam.amazonaws.com",
    )
    assert event.source_ip == "203.0.113.20"
    # A long-term key is kept only as its fingerprint, never as text.
    assert event.session_id is None
    assert event.token_hash == fingerprint(LONG_KEY)
    stored = json.dumps(event.__dict__, default=str)
    assert LONG_KEY not in stored
    assert "s3cr3t" not in stored
    assert "AKIAEXAMPLEKEY000002" not in stored
    assert json.loads(event.extra)["requestParameters"] == "userName"


def test_cloudtrail_identities() -> None:
    assert _event(_console(DAY, ROOT, "Success", "No")).user_name == "root"
    role = _event(_trail(DAY, "ListUsers", _role("Admin", "alice@example.test")))
    assert role.user_name == "Admin/alice@example.test"
    assert role.session_id == TEMP_KEY
    assert role.token_hash == fingerprint(TEMP_KEY)
    service = {"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}
    call = _event(_trail(DAY, "Decrypt", service, ip="cloudtrail.amazonaws.com", source="kms.amazonaws.com"))
    assert call.user_name == "cloudtrail.amazonaws.com"
    assert call.source_ip is None
    assert call.event_category == "cloud"
    hidden = dict(_iam_user("x"), userName="HIDDEN_DUE_TO_SECURITY_REASONS", arn=None)
    assert _event(_trail(DAY, "ConsoleLogin", hidden, source="signin.amazonaws.com")).user_name is None


def test_cloudtrail_outcomes() -> None:
    failed = _event(_console(DAY, _iam_user("bob"), "Failure", "No"))
    assert (failed.event_category, failed.event_outcome) == ("authentication", "failure")
    assert json.loads(failed.extra)["MFAUsed"] == "No"
    denied = _event(_trail(DAY, "AssumeRole", _iam_user("bob"), source="sts.amazonaws.com", error="AccessDenied"))
    assert (denied.event_outcome, denied.event_code, denied.message) == ("failure", "AccessDenied", "not authorized")


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        (ADMIN_POLICY, True),
        (quote(ADMIN_POLICY), True),
        (json.dumps({"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}}), True),
        (json.dumps({"Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}), False),
        (json.dumps({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}), False),
        (SCOPED_POLICY, False),
        ("{not json", None),
        ("[1, 2]", None),
        (json.dumps({"Statement": "x"}), None),
        ("x" * 200_000, None),
        (None, None),
    ],
)
def test_policy_document_is_reduced_to_one_flag(document: object, expected: bool | None) -> None:
    request = {"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/p", "policyDocument": document, "setAsDefault": True}
    event = _event(_trail(DAY, "CreatePolicyVersion", _iam_user("admin"), request=request))
    extra = json.loads(event.extra)
    assert extra.get("grantsAllActions") is expected
    assert event.target_resource == f"arn:aws:iam::{ACCOUNT}:policy/p"
    assert "Statement" not in json.dumps(event.__dict__, default=str)


def test_eventbridge_and_records_wrappers(tmp_path: Path) -> None:
    inner = _trail(DAY, "StopLogging", _iam_user("admin"), source="cloudtrail.amazonaws.com", request={"name": "main"})
    wrapped = {"detail-type": "AWS API Call via CloudTrail", "source": "aws.cloudtrail", "detail": inner}
    event = _event(wrapped)
    assert (event.log_product, event.event_action, event.target_resource) == ("aws", "StopLogging", "main")
    path = tmp_path / "123_CloudTrail_us-east-1.json"
    path.write_text(json.dumps({"Records": [inner, inner]}), encoding="utf-8")
    assert len([item for item in iter_records(path) if isinstance(item, tuple)]) == 2


@pytest.mark.parametrize(
    "record",
    [
        {"eventSource": "iam.amazonaws.com", "eventName": "X", "eventTime": "bad", "userIdentity": "text"},
        {
            "eventSource": "iam.amazonaws.com",
            "eventName": "X",
            "eventTime": None,
            "eventVersion": 1,
            "requestParameters": "x",
        },
        {"eventSource": 5, "eventName": "X", "eventTime": "2026-12-07T00:00:00Z", "userIdentity": {}},
        {"eventType": "user.session.start", "published": "2026-12-07T00:00:00Z", "actor": {}, "outcome": "x"},
        {
            "eventType": "x",
            "published": 1,
            "actor": {"alternateId": ["list"]},
            "outcome": {"result": None},
            "target": "t",
        },
        {"kind": "admin#reports#activity", "id": "x", "events": "x", "actor": None},
        {"kind": "admin#reports#activity", "id": {"time": "2026-12-07T00:00:00Z"}, "events": [{"parameters": "x"}]},
        {"kind": "admin#reports#activity", "id": {}, "event": {"parameters": [1, {"name": 2}, {"name": "a"}]}},
    ],
)
def test_malformed_records_do_not_raise(record: dict) -> None:
    normalize(record, Path("log.json"), 1)


# Okta System Log records


def _okta(
    when: datetime,
    event_type: str,
    user: str,
    ip: str,
    result: str = "SUCCESS",
    *,
    session: str = "idxSESSION1",
    country: str = "United States",
    reason: str | None = None,
    targets: list[dict] | None = None,
    actor_type: str = "User",
) -> dict:
    return {
        "uuid": f"{event_type}-{when.timestamp()}-{ip}",
        "published": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "eventType": event_type,
        "displayMessage": "Okta event",
        "severity": "WARN" if result in {"FAILURE", "DENY"} else "INFO",
        "actor": {"id": "00u1", "type": actor_type, "alternateId": user, "displayName": "Person"},
        "client": {
            "ipAddress": ip,
            "userAgent": {"rawUserAgent": "Mozilla/5.0"},
            "geographicalContext": {"city": "Springfield", "country": country},
        },
        "authenticationContext": {"externalSessionId": session},
        "outcome": {"result": result, "reason": reason},
        "securityContext": {"asOrg": "example isp", "isProxy": False},
        "debugContext": {"debugData": {"threatSuspected": "false", "dtHash": "abc", "requestUri": "/api/v1/x"}},
        "transaction": {"type": "WEB", "id": "t1"},
        "target": targets or [],
    }


def test_okta_record_is_mapped() -> None:
    targets = [
        {"type": "User", "alternateId": "victim@example.test", "displayName": "Victim"},
        {"type": "AppInstance", "alternateId": "unknown", "displayName": "Okta Dashboard"},
    ]
    event = _event(
        _okta(
            DAY,
            "user.session.start",
            "a@example.test",
            "203.0.113.40",
            "FAILURE",
            reason="INVALID_CREDENTIALS",
            targets=targets,
        )
    )
    assert (event.log_product, event.log_service, event.event_dataset) == ("okta", "okta", "okta.system")
    assert (event.event_category, event.event_outcome, event.event_code) == (
        "authentication",
        "failure",
        "INVALID_CREDENTIALS",
    )
    assert (event.user_name, event.user_email, event.user_id) == ("a@example.test", "a@example.test", "00u1")
    assert (event.target_user_name, event.target_resource) == ("victim@example.test", "AppInstance: Okta Dashboard")
    assert (event.source_ip, event.session_id, event.user_agent) == ("203.0.113.40", "idxSESSION1", "Mozilla/5.0")
    assert event.severity == "medium"
    extra = json.loads(event.extra)
    assert (extra["country"], extra["threatSuspected"]) == ("United States", "false")
    # Debug hashes are not kept. The request path is, because community Okta rules match
    # on it; its query string is dropped (see test_sigma_cloud_fields).
    assert "dtHash" not in event.extra
    assert extra["requestUri"] == "/api/v1/x"


@pytest.mark.parametrize(
    ("event_type", "result", "category", "outcome"),
    [
        ("user.authentication.auth_via_mfa", "FAILURE", "authentication", "failure"),
        ("policy.evaluate_sign_on", "ALLOW", "session", "success"),
        ("policy.evaluate_sign_on", "CHALLENGE", "session", "unknown"),
        ("user.mfa.factor.deactivate", "SUCCESS", "iam", "success"),
        ("security.threat.detected", "DENY", "alert", "failure"),
        ("workflow.something", "SKIPPED", "other", "unknown"),
    ],
)
def test_okta_categories(event_type: str, result: str, category: str, outcome: str) -> None:
    event = _event(_okta(DAY, event_type, "a@example.test", "203.0.113.40", result))
    assert (event.event_category, event.event_outcome) == (category, outcome)


def test_okta_threat_detection_is_a_vendor_alert_without_a_user() -> None:
    event = _event(
        _okta(
            DAY,
            "security.threat.detected",
            "203.0.113.41",
            "203.0.113.41",
            "DENY",
            actor_type="IP address",
            session="unknown",
        )
    )
    assert (event.event_kind, event.rule_name) == ("alert", "Okta ThreatInsight")
    assert event.user_name is None
    assert event.session_id is None


# Google Workspace Reports API records


def _gws(
    when: datetime, name: str, user: str, ip: str, methods: list[str], app: str = "login", **params: object
) -> dict:
    parameters: list[dict] = [{"name": "login_type", "value": "google_password"}]
    if methods:
        parameters.append({"name": "login_challenge_method", "multiValue": methods})
    for key, value in params.items():
        parameters.append(
            {"name": key, "boolValue": value} if isinstance(value, bool) else {"name": key, "value": value}
        )
    return {
        "kind": "admin#reports#activity",
        "id": {"time": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "applicationName": app, "customerId": "C0123"},
        "actor": {"email": user, "profileId": "1001"},
        "ipAddress": ip,
        "events": [{"type": "login", "name": name, "parameters": parameters}],
    }


def test_workspace_record_is_mapped() -> None:
    event = _event(
        _gws(DAY, "login_failure", "a@example.test", "203.0.113.50", ["password", "idv_preregistered_phone"])
    )
    assert (event.log_product, event.log_service, event.event_dataset) == (
        "google_workspace",
        "login",
        "google_workspace.login",
    )
    assert (event.event_category, event.event_action, event.event_outcome) == (
        "authentication",
        "login_failure",
        "failure",
    )
    assert (event.user_name, event.user_id, event.source_ip, event.cloud_account_id) == (
        "a@example.test",
        "1001",
        "203.0.113.50",
        "C0123",
    )
    extra = json.loads(event.extra)
    assert extra["login_challenge_method"] == "password,idv_preregistered_phone"


def test_workspace_challenge_status_and_unlisted_parameters() -> None:
    failed = _event(
        _gws(DAY, "login_verification", "a@example.test", "203.0.113.50", [], login_challenge_status="Challenge Failed")
    )
    assert failed.event_outcome == "failure"
    passed = _event(
        _gws(DAY, "login_verification", "a@example.test", "203.0.113.50", [], login_challenge_status="Challenge Passed")
    )
    assert passed.event_outcome == "success"
    admin = _event(
        _gws(
            DAY,
            "CHANGE_PASSWORD",
            "admin@example.test",
            "203.0.113.51",
            [],
            app="admin",
            USER_EMAIL="b@example.test",
            NEW_VALUE="hunter2",
        )
    )
    assert (admin.event_category, admin.target_user_name) == ("iam", "b@example.test")
    assert "hunter2" not in json.dumps(admin.__dict__, default=str)


def test_workspace_single_event_shape_and_items_wrapper(tmp_path: Path) -> None:
    record = _gws(DAY, "login_success", "a@example.test", "203.0.113.50", ["password"])
    single = dict(record)
    single["event"] = single.pop("events")[0]
    assert _event(single).event_action == "login_success"
    path = tmp_path / "activities.json"
    path.write_text(
        json.dumps({"kind": "admin#reports#activities", "items": [record, record, record]}), encoding="utf-8"
    )
    assert len([item for item in iter_records(path) if isinstance(item, tuple)]) == 3


# Checks on a case with attacks and look-alikes


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    logs = tmp_path_factory.mktemp("logs")
    when = DAY + timedelta(days=1, hours=10)
    minute = timedelta(minutes=1)
    trail: list[dict] = [
        # Root signs in without MFA; on another day with MFA.
        _console(when, ROOT, "Success", "No", ip="203.0.113.60"),
        _console(when + timedelta(days=1), ROOT, "Success", "Yes", ip="203.0.113.61"),
        # A key made for someone else, and keys people make for themselves.
        _trail(when, "CreateAccessKey", _iam_user("mallory"), request={"userName": "backup-svc"}),
        _trail(when, "CreateAccessKey", _iam_user("carol"), request={"userName": "carol"}),
        _trail(when, "CreateAccessKey", _role("Admin", "dave@example.test"), request={"userName": "dave"}),
        _trail(when, "CreateAccessKey", _iam_user("erin"), request=None),
        # Policies that grant everything, one that does not, and one that failed.
        _trail(
            when,
            "CreatePolicyVersion",
            _iam_user("mallory"),
            request={"policyArn": "arn:p/open", "policyDocument": quote(ADMIN_POLICY), "setAsDefault": True},
        ),
        _trail(
            when, "PutRolePolicy", _iam_user("carol"), request={"roleName": "reader", "policyDocument": SCOPED_POLICY}
        ),
        _trail(
            when,
            "PutUserPolicy",
            _iam_user("eve"),
            request={"userName": "eve", "policyDocument": ADMIN_POLICY},
            error="AccessDenied",
        ),
        # Logging stopped, and a stop that was refused.
        _trail(when, "StopLogging", _iam_user("mallory"), source="cloudtrail.amazonaws.com", request={"name": "main"}),
        _trail(
            when,
            "StopLogging",
            _iam_user("eve"),
            source="cloudtrail.amazonaws.com",
            request={"name": "main"},
            error="AccessDenied",
        ),
    ]
    for index in range(4):
        trail.append(
            _trail(
                when + index * minute,
                "AssumeRole",
                _role("Dev", "probe"),
                source="sts.amazonaws.com",
                request={"roleArn": f"arn:r/{index}"},
                error="AccessDenied",
            )
        )
    for index in range(3):
        trail.append(
            _trail(
                when + index * minute,
                "AssumeRole",
                _role("Ci", "job"),
                source="sts.amazonaws.com",
                request={"roleArn": "arn:r/deploy"},
                error="AccessDenied",
            )
        )
    for index in range(4):
        trail.append(_console(when + index * minute, _iam_user("frank"), "Failure", "Yes", ip="203.0.113.62"))
        trail.append(
            _console(when + timedelta(hours=3) + index * minute, _iam_user("gina"), "Failure", "No", ip="203.0.113.63")
        )
    _write(logs / "cloudtrail.json", trail)

    okta: list[dict] = []
    for index, user in enumerate(("u1@example.test", "u2@example.test", "u3@example.test")):
        okta.append(
            _okta(
                when + index * minute,
                "user.account.lock",
                user,
                "203.0.113.70",
                "FAILURE",
                reason="LOCKED_OUT",
                session=f"l{index}",
            )
        )
    for index, user in enumerate(("v1@example.test", "v2@example.test")):
        okta.append(
            _okta(
                when + index * minute,
                "user.account.lock",
                user,
                "203.0.113.71",
                "FAILURE",
                reason="LOCKED_OUT",
                session=f"m{index}",
            )
        )
    for index in range(4):
        okta.append(
            _okta(
                when + index * minute,
                "user.authentication.auth_via_mfa",
                "pushed@example.test",
                "203.0.113.72",
                "FAILURE",
                session=f"p{index}",
            )
        )
    okta.append(
        _okta(when, "policy.evaluate_sign_on", "hijacked@example.test", "203.0.113.73", "ALLOW", session="s-far")
    )
    okta.append(
        _okta(
            when + minute,
            "policy.evaluate_sign_on",
            "hijacked@example.test",
            "198.51.100.73",
            "ALLOW",
            session="s-far",
            country="Germany",
        )
    )
    okta.append(_okta(when, "user.session.start", "nearby@example.test", "203.0.113.74", session="s-near"))
    okta.append(
        _okta(when + minute, "user.authentication.sso", "nearby@example.test", "203.0.113.75", session="s-near")
    )
    okta.append(_okta(when, "user.session.start", "moved@example.test", "203.0.113.76", session="s-slow"))
    okta.append(
        _okta(when + 30 * minute, "user.authentication.sso", "moved@example.test", "198.51.100.76", session="s-slow")
    )
    okta.append(_okta(when, "system.idp.lifecycle.create", "admin@example.test", "203.0.113.77"))
    okta.append(_okta(when, "system.api_token.create", "admin@example.test", "203.0.113.77"))
    _write(logs / "okta.json", okta)

    gws: list[dict] = []
    for index in range(4):
        gws.append(
            _gws(
                when + index * minute,
                "login_failure",
                "phoned@example.test",
                "203.0.113.80",
                ["password", "idv_preregistered_phone"],
            )
        )
        gws.append(
            _gws(
                when + timedelta(hours=2) + index * minute,
                "login_failure",
                "typo@example.test",
                "203.0.113.81",
                ["password"],
            )
        )
    _write(logs / "workspace.json", gws)

    path = tmp_path_factory.mktemp("case") / "case.duckdb"
    with CaseStore(path) as store:
        ingest_paths(store, [logs])
        report, alerts = run_detections(store, packaged_rules_dir())
    assert report.rule_errors == []
    return alerts


def _by(alerts: list[StoredAlert], analytic: str) -> list[StoredAlert]:
    return [alert for alert in alerts if alert.analytic_id == analytic]


def _values(alerts: list[StoredAlert], analytic: str, kind: str) -> set[str]:
    return {entity.value.lower() for alert in _by(alerts, analytic) for entity in alert.entities if entity.type == kind}


def test_root_sign_in_without_mfa(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-AWS-001", "ip") == {"203.0.113.60"}
    # Both root sign-ins are reported as root use.
    assert len(_by(detected, "sigma:tw-aws-root-activity")) == 2


def test_access_key_for_another_user(detected: list[StoredAlert]) -> None:
    alerts = _by(detected, "TW-AWS-002")
    assert _values(detected, "TW-AWS-002", "user") == {"mallory"}
    assert "backup-svc" in alerts[0].description


def test_policy_that_grants_everything(detected: list[StoredAlert]) -> None:
    alerts = _by(detected, "TW-AWS-003")
    assert _values(detected, "TW-AWS-003", "user") == {"mallory"}
    assert "CreatePolicyVersion on arn:p/open" in alerts[0].description


def test_logging_stopped(detected: list[StoredAlert]) -> None:
    assert _values(detected, "sigma:tw-aws-cloudtrail-stopped", "user") == {"mallory"}


def test_denied_role_assumptions(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-AWS-004", "user") == {"dev/probe"}


def test_lockouts_across_accounts(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-SPRAY-006", "ip") == {"203.0.113.70"}


def test_mfa_failures_from_new_sources(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-MFA-001", "user") == {"pushed@example.test", "phoned@example.test", "frank"}


def test_okta_session_from_two_addresses(detected: list[StoredAlert]) -> None:
    severity = {
        entity.value: alert.severity
        for alert in _by(detected, "TW-SESSION-002")
        for entity in alert.entities
        if entity.type == "user"
    }
    assert severity == {"hijacked@example.test": "high", "nearby@example.test": "medium"}


def test_okta_tenant_changes(detected: list[StoredAlert]) -> None:
    assert len(_by(detected, "sigma:tw-okta-identity-provider")) == 1
    assert len(_by(detected, "sigma:tw-okta-api-token-created")) == 1
