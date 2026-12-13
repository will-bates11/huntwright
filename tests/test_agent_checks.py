"""Agent behaviour checks and the shared stage list across AWS, Okta and Google Workspace.

Each attack has a look-alike from normal automation that must stay quiet: a coding agent on
the person's own network, a deploy pipeline, an assistant service on two addresses in one
network, and administrators at their usual desk. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.native import interesting_sequence
from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.detect.stages import _names
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 0, 0, 0)
ACCOUNT = "111122223333"
READS = [
    ("iam", "ListUsers"),
    ("iam", "ListRoles"),
    ("iam", "ListPolicies"),
    ("iam", "GetAccountSummary"),
    ("iam", "ListGroups"),
    ("iam", "ListAccessKeys"),
    ("iam", "GetUser"),
    ("s3", "ListBuckets"),
    ("s3", "GetBucketPolicy"),
    ("ec2", "DescribeInstances"),
    ("ec2", "DescribeSecurityGroups"),
    ("lambda", "ListFunctions"),
    ("rds", "DescribeDBInstances"),
    ("kms", "ListKeys"),
    ("secretsmanager", "ListSecrets"),
    ("organizations", "DescribeOrganization"),
]


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.") + f"{value.microsecond // 1000:03d}Z"


def _user(name: str, key: str) -> dict:
    return {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLE",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "userName": name,
    }


def _role(role: str, session: str, key: str) -> dict:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/{session}",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "sessionContext": {"attributes": {"mfaAuthenticated": "false"}},
    }


def _trail(when: datetime, service: str, name: str, identity: dict, ip: str, *, request: dict | None = None) -> dict:
    return {
        "eventVersion": "1.08",
        "userIdentity": identity,
        "eventTime": _iso(when),
        "eventSource": f"{service}.amazonaws.com",
        "eventName": name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": ip,
        "userAgent": "Boto3/1.34",
        "requestParameters": request,
        "responseElements": None,
        "eventType": "AwsApiCall",
        "readOnly": name.startswith(("List", "Get", "Describe")),
        "recipientAccountId": ACCOUNT,
    }


def _okta(when: datetime, event_type: str, user: str, ip: str, session: str = "idxSESSION1") -> dict:
    return {
        "uuid": f"{event_type}-{when.timestamp()}-{ip}-{user}",
        "published": _iso(when),
        "eventType": event_type,
        "displayMessage": "Okta event",
        "severity": "INFO",
        "actor": {"id": "00u1", "type": "User", "alternateId": user, "displayName": "Person"},
        "client": {
            "ipAddress": ip,
            "userAgent": {"rawUserAgent": "Mozilla/5.0"},
            "geographicalContext": {"city": "Springfield", "country": "United States"},
        },
        "authenticationContext": {"externalSessionId": session},
        "outcome": {"result": "SUCCESS"},
        "securityContext": {"asOrg": "example isp", "isProxy": False},
        "debugContext": {"debugData": {"requestUri": "/api/v1/x"}},
        "transaction": {"type": "WEB", "id": "t1"},
        "target": [{"type": "User", "alternateId": "carol@example.test", "displayName": "Carol"}],
    }


def _turns(start: datetime, calls: list, size: int, inner_s: float, pause_s: float) -> list[tuple[datetime, object]]:
    out: list[tuple[datetime, object]] = []
    when = start
    for index, call in enumerate(calls):
        if index and index % size == 0:
            when += timedelta(seconds=pause_s)
        out.append((when, call))
        when += timedelta(seconds=inner_s)
    return out


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows.sort(key=lambda row: row.get("eventTime") or row.get("published") or "")
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    logs = tmp_path_factory.mktemp("logs")
    trail: list[dict] = []
    okta: list[dict] = []
    calls = READS * 3
    for day in range(4):
        morning = DAY + timedelta(days=day, hours=9)
        # Alice signs in from home and drives a coding agent through her SSO role.
        okta.append(_okta(morning, "user.session.start", "alice@example.test", "198.51.100.10"))
        sso = _role("AWSReservedSSO_Dev_1a2", "alice@example.test", "ASIA" + "ALICESSOSESSION1")
        for when, (service, name) in _turns(morning + timedelta(minutes=5), calls, 4, 0.4, 20):
            trail.append(_trail(when, service, name, sso, "198.51.100.10"))
        # Bob administers Okta from the office.
        okta.append(_okta(morning, "user.session.start", "bob@example.test", "192.0.2.30"))
        okta.append(
            _okta(morning + timedelta(minutes=2), "user.session.access_admin_app", "bob@example.test", "192.0.2.30")
        )
        okta.append(
            _okta(morning + timedelta(minutes=3), "user.account.privilege.grant", "bob@example.test", "192.0.2.30")
        )
        # A deploy pipeline on runners in one network: fast reads, then a scoped policy write.
        runner = f"192.0.2.{40 + day}"
        deploy = _role("deploy", f"run-{day}", "ASIA" + f"DEPLOYRUNSESSIO{day}")
        for index, (service, name) in enumerate(calls):
            trail.append(_trail(morning + timedelta(hours=1, milliseconds=60 * index), service, name, deploy, runner))
        trail.append(_trail(morning + timedelta(hours=1, seconds=10), "iam", "PutRolePolicy", deploy, runner))
        # An assistant service invokes a model all day from two addresses in one network.
        assistant = _role("assistant", "task-1", "ASIA" + "ASSISTANTSESSIO1")
        for minute in range(0, 24 * 60, 4):
            ip = "192.0.2.50" if minute % 8 else "192.0.2.51"
            trail.append(_trail(DAY + timedelta(days=day, minutes=minute), "bedrock", "InvokeModel", assistant, ip))

    attack = DAY + timedelta(days=2, hours=3)
    # A leaked key: recon in agent turns, then a login profile for another user.
    leaked = _user("ci-old", "AKIA" + "LEAKEDKEYEXAMPL1")
    for when, (service, name) in _turns(attack, calls, 4, 0.5, 15):
        trail.append(_trail(when, service, name, leaked, "203.0.113.40"))
    trail.append(
        _trail(
            attack + timedelta(minutes=5),
            "iam",
            "CreateLoginProfile",
            leaked,
            "203.0.113.40",
            request={"userName": "svc-report"},
        )
    )
    # Bob's Okta session replayed from elsewhere, with no sign-in.
    okta.append(_okta(attack, "user.account.privilege.grant", "bob@example.test", "203.0.113.41", "idxSTOLEN"))
    # A stolen key checks model access and then invokes models.
    stolen = _user("ml-batch", "AKIA" + "STOLENMLKEYEXAM1")
    trail.append(_trail(attack, "bedrock", "ListFoundationModels", stolen, "203.0.113.42"))
    for index in range(12):
        trail.append(
            _trail(attack + timedelta(seconds=5 + index * 7), "bedrock", "InvokeModel", stolen, "203.0.113.42")
        )
    # A key worked for 13 hours, one call a minute.
    export = _user("data-export", "AKIA" + "EXPORTKEYEXAMPL1")
    for index in range(13 * 60):
        service, name = (("s3", "GetObject"), ("dynamodb", "Scan"), ("s3", "ListObjectsV2"))[index % 3]
        trail.append(_trail(attack + timedelta(minutes=index), service, name, export, "203.0.113.43"))
    # One session token from two networks.
    moved = _role("worker", "w-1", "ASIA" + "MOVEDSESSIONEX01")
    trail.append(_trail(attack, "s3", "ListBuckets", moved, "192.0.2.60"))
    trail.append(_trail(attack + timedelta(minutes=3), "s3", "ListBuckets", moved, "203.0.113.44"))

    _write(logs / "cloudtrail.json", trail)
    _write(logs / "okta.json", okta)
    path = tmp_path_factory.mktemp("case") / "case.duckdb"
    with CaseStore(path) as store:
        ingest_paths(store, [logs])
        report, alerts = run_detections(store, packaged_rules_dir())
    assert report.rule_errors == []
    return alerts


def _values(alerts: list[StoredAlert], analytic: str, kind: str) -> set[str]:
    return {
        entity.value.lower()
        for alert in alerts
        if alert.analytic_id == analytic
        for entity in alert.entities
        if entity.type == kind
    }


def test_agent_turns_from_a_new_network(detected: list[StoredAlert]) -> None:
    # Alice's coding agent has the same rhythm from the network she signs in from.
    assert _values(detected, "TW-AGENT-001", "ip") == {"203.0.113.40"}


def test_speed_checks_skip_vouched_automation(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-CADENCE-001", "ip") <= {"203.0.113.40"}
    assert not _values(detected, "TW-CRED-001", "ip") & {"198.51.100.10", "192.0.2.40", "192.0.2.41"}


def test_sensitive_change_from_a_new_network(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-STAGE-001", "ip") == {"203.0.113.40", "203.0.113.41"}
    # The office grant and the pipeline's scoped policy write stay quiet.
    assert "bob@example.test" in _values(detected, "TW-STAGE-001", "user")


def test_chain_spans_platform_stages_and_names_the_address(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-CHAIN-001", "user") == {"ci-old"}
    assert _values(detected, "TW-CHAIN-001", "ip") == {"203.0.113.40"}


def test_tireless_session(detected: list[StoredAlert]) -> None:
    # The assistant runs around the clock too, from its usual network.
    assert _values(detected, "TW-AGENT-002", "ip") == {"203.0.113.43"}


def test_model_access_then_invocation(detected: list[StoredAlert]) -> None:
    assert _values(detected, "TW-AI-001", "ip") == {"203.0.113.42"}


def test_token_reuse_needs_two_networks(detected: list[StoredAlert]) -> None:
    alerts = [alert for alert in detected if alert.analytic_id == "TW-CRED-002"]
    assert len(alerts) == 1
    assert {entity.value for entity in alerts[0].entities if entity.type == "user"} == {"worker/w-1"}


@pytest.mark.parametrize(
    ("sequence", "expected"),
    [
        ("recon>persistence", True),
        ("recon>defense_evasion", True),
        ("credential>persistence", True),
        ("persistence>recon", False),
        ("recon>collection", False),
        ("collection>defense_evasion", False),
    ],
)
def test_platform_sequences(sequence: str, expected: bool) -> None:
    assert interesting_sequence(sequence) is expected


def test_operation_names_are_quoted_safely() -> None:
    assert _names(("A", "B")) == "('A', 'B')"
    with pytest.raises(ValueError):
        _names(("x' OR '1'='1",))
