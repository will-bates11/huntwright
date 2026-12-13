"""Google Cloud audit logs, and model misuse on Azure and Google Cloud.

Each attack has a look-alike from normal use that must stay quiet: an application that
calls its model all day from its usual network, an administrator who reads an account
key at the office, and a service account that grants a routine role. Every value is
invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.read import iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.models import Event
from tracewright.redact import fingerprint
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 7, 0, 0, 0)
PROJECT = "example-prod"
AUDIT = "type.googleapis.com/google.cloud.audit.AuditLog"
ACCOUNT = (
    "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/ai"
    "/providers/Microsoft.CognitiveServices/accounts/{}"
)


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _gcp(
    when: datetime,
    service: str,
    method: str,
    who: str,
    ip: str,
    *,
    resource: str = "",
    kind: str = "activity",
    status: dict | None = None,
    service_data: dict | None = None,
    key: str | None = None,
) -> dict:
    auth: dict = {"principalEmail": who}
    if key:
        auth["serviceAccountKeyName"] = key
    payload: dict = {
        "@type": AUDIT,
        "status": status or {},
        "authenticationInfo": auth,
        "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": "google-cloud-sdk"},
        "serviceName": service,
        "methodName": method,
        "resourceName": resource or f"projects/{PROJECT}",
    }
    if service_data:
        payload["serviceData"] = service_data
    return {
        "insertId": f"{method}-{when.timestamp()}-{ip}",
        "logName": f"projects/{PROJECT}/logs/cloudaudit.googleapis.com%2F{kind}",
        "timestamp": _iso(when),
        "severity": "ERROR" if status else "NOTICE",
        "resource": {"type": "audited_resource", "labels": {"project_id": PROJECT, "location": "us-central1"}},
        "protoPayload": payload,
    }


def _grant(role: str) -> dict:
    return {"policyDelta": {"bindingDeltas": [{"action": "ADD", "role": role, "member": "user:x@example.test"}]}}


def _event(record: dict) -> Event:
    event = normalize(record, Path("audit.json"), 1)
    assert event is not None
    return event


def test_gcp_audit_record_is_mapped() -> None:
    record = _gcp(
        DAY,
        "cloudresourcemanager.googleapis.com",
        "SetIamPolicy",
        "ops@example.test",
        "203.0.113.70",
        service_data=_grant("roles/owner"),
        key="projects/example-prod/serviceAccounts/sa@example.iam/keys/abc123",
    )
    event = _event(record)
    assert (event.log_product, event.log_service, event.event_dataset) == ("gcp", "audit", "gcp.audit")
    assert (event.event_category, event.event_action, event.event_outcome) == ("iam", "SetIamPolicy", "success")
    assert (event.user_name, event.source_ip, event.target_resource) == (
        "ops@example.test",
        "203.0.113.70",
        f"projects/{PROJECT}",
    )
    assert (event.cloud_provider, event.cloud_account_id, event.cloud_region) == ("gcp", PROJECT, "us-central1")
    # The key name is kept only as its fingerprint.
    assert event.token_hash == fingerprint("projects/example-prod/serviceAccounts/sa@example.iam/keys/abc123")
    assert "abc123" not in json.dumps(event.__dict__, default=str)
    extra = json.loads(event.extra)
    assert (extra["logKind"], extra["addedRoles"], extra["privilegedRoleAdded"]) == (
        "activity",
        "roles/owner",
        True,
    )


def test_gcp_failure_and_routine_grant() -> None:
    failed = _event(
        _gcp(
            DAY,
            "iam.googleapis.com",
            "google.iam.admin.v1.CreateServiceAccountKey",
            "x@example.test",
            "203.0.113.71",
            status={"code": 7, "message": "Permission denied"},
        )
    )
    assert (failed.event_outcome, failed.event_code) == ("failure", "7")
    routine = _event(
        _gcp(
            DAY,
            "cloudresourcemanager.googleapis.com",
            "SetIamPolicy",
            "x@example.test",
            "203.0.113.71",
            service_data=_grant("roles/logging.viewer"),
        )
    )
    assert json.loads(routine.extra)["privilegedRoleAdded"] is False


@pytest.mark.parametrize(
    "record",
    [
        {"protoPayload": {"@type": AUDIT, "methodName": 5, "status": "x", "authenticationInfo": []}},
        {"protoPayload": {"@type": AUDIT, "methodName": "x", "serviceData": {"policyDelta": {"bindingDeltas": "x"}}}},
        {
            "protoPayload": {
                "@type": AUDIT,
                "methodName": "SetIamPolicy",
                "status": {"code": True},
                "serviceData": {"policyDelta": {"bindingDeltas": [1, {"action": None}, {"action": "ADD", "role": []}]}},
                "requestMetadata": {"callerIp": "not-an-ip"},
            },
            "timestamp": "bad",
            "logName": 5,
            "resource": "x",
        },
    ],
)
def test_malformed_gcp_records_do_not_raise(record: dict) -> None:
    normalize(record, Path("audit.json"), 1)


def test_cloud_logging_entries_wrapper(tmp_path: Path) -> None:
    record = _gcp(DAY, "iam.googleapis.com", "google.iam.admin.v1.ListServiceAccounts", "x@example.test", "192.0.2.9")
    path = tmp_path / "entries.json"
    path.write_text(json.dumps({"entries": [record, record], "nextPageToken": "t"}), encoding="utf-8")
    assert len([item for item in iter_records(path) if isinstance(item, tuple)]) == 2


def _azure_activity(when: datetime, operation: str, caller: str, ip: str, account: str) -> dict:
    return {
        "time": _iso(when),
        "resourceId": ACCOUNT.format(account),
        "operationName": operation,
        "category": "Administrative",
        "resultType": "Success",
        "resultSignature": "Succeeded.200",
        "callerIpAddress": ip,
        "caller": caller,
        "level": "Information",
        "correlationId": f"{operation}-{when.timestamp()}",
        "properties": {},
    }


def _azure_call(when: datetime, ip: str, account: str, operation: str = "ChatCompletions_Create") -> dict:
    return {
        "time": _iso(when),
        # Data-plane logs write the resource id in capitals.
        "resourceId": ACCOUNT.format(account).upper(),
        "category": "RequestResponse",
        "operationName": operation,
        "callerIpAddress": ip,
        "durationMs": 800,
        "properties": json.dumps({"modelDeploymentName": "chat", "responseCode": 200}),
    }


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    logs = tmp_path_factory.mktemp("logs")
    activity: list[dict] = []
    calls: list[dict] = []
    gcp: list[dict] = []
    for day in range(4):
        morning = DAY + timedelta(days=day, hours=9)
        # A support chatbot calls its Azure model with the account key all day, from its network.
        for minute in range(0, 24 * 60, 3):
            calls.append(
                _azure_call(DAY + timedelta(days=day, minutes=minute), f"192.0.2.{20 + minute % 2}", "chatbot")
            )
        # A Vertex pipeline on runners in one network looks its model up, then calls Gemini all day.
        runner = f"192.0.2.{30 + day}"
        gcp.append(
            _gcp(
                DAY + timedelta(days=day),
                "aiplatform.googleapis.com",
                "google.cloud.aiplatform.v1.ModelGardenService.GetPublisherModel",
                "pipeline@example-prod.iam.gserviceaccount.com",
                runner,
                kind="data_access",
            )
        )
        for minute in range(0, 24 * 60, 5):
            gcp.append(
                _gcp(
                    DAY + timedelta(days=day, minutes=minute),
                    "aiplatform.googleapis.com",
                    "google.cloud.aiplatform.v1.PredictionService.GenerateContent",
                    "pipeline@example-prod.iam.gserviceaccount.com",
                    runner,
                    kind="data_access",
                )
            )
        # An administrator grants a routine role and reads service accounts from the office.
        gcp.append(
            _gcp(
                morning,
                "cloudresourcemanager.googleapis.com",
                "SetIamPolicy",
                "admin@example.test",
                "198.51.100.20",
                service_data=_grant("roles/logging.viewer"),
            )
        )
        gcp.append(
            _gcp(
                morning + timedelta(minutes=1),
                "iam.googleapis.com",
                "google.iam.admin.v1.ListServiceAccounts",
                "admin@example.test",
                "198.51.100.20",
            )
        )
    # The same administrator reads an account key at the office and calls the model once.
    office = DAY + timedelta(days=3, hours=10)
    activity.append(
        _azure_activity(
            office,
            "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION",
            "admin@example.test",
            "198.51.100.20",
            "chatbot",
        )
    )
    calls.append(_azure_call(office + timedelta(minutes=1), "198.51.100.20", "chatbot"))

    attack = DAY + timedelta(days=2, hours=3)
    # Azure: a stolen sign-in lists the keys of another account, then the key is used.
    activity.append(
        _azure_activity(
            attack,
            "MICROSOFT.COGNITIVESERVICES/ACCOUNTS/LISTKEYS/ACTION",
            "dev@example.test",
            "203.0.113.80",
            "research",
        )
    )
    for index in range(15):
        calls.append(_azure_call(attack + timedelta(seconds=30 + index * 6), "203.0.113.80", "research"))
    # Google Cloud: a leaked service account key turns on Vertex AI and calls Gemini.
    leaked = "builder@example-prod.iam.gserviceaccount.com"
    gcp.append(
        _gcp(
            attack,
            "serviceusage.googleapis.com",
            "google.api.serviceusage.v1.ServiceUsage.EnableService",
            leaked,
            "203.0.113.81",
            resource="projects/123/services/aiplatform.googleapis.com",
        )
    )
    for index in range(12):
        gcp.append(
            _gcp(
                attack + timedelta(seconds=20 + index * 5),
                "aiplatform.googleapis.com",
                "google.cloud.aiplatform.v1.PredictionService.StreamGenerateContent",
                leaked,
                "203.0.113.81",
                kind="data_access",
            )
        )
    # The same key makes itself an owner and turns off a log sink.
    gcp.append(
        _gcp(
            attack + timedelta(minutes=3),
            "cloudresourcemanager.googleapis.com",
            "SetIamPolicy",
            leaked,
            "203.0.113.81",
            service_data=_grant("roles/owner"),
        )
    )
    gcp.append(
        _gcp(
            attack + timedelta(minutes=4),
            "logging.googleapis.com",
            "google.logging.v2.ConfigServiceV2.DeleteSink",
            leaked,
            "203.0.113.81",
            resource=f"projects/{PROJECT}/sinks/siem",
        )
    )

    for name, rows in (("activity.json", activity), ("diagnostics.json", calls)):
        (logs / name).write_text(json.dumps({"records": rows}), encoding="utf-8")
    gcp.sort(key=lambda row: row["timestamp"])
    (logs / "gcp_audit.json").write_text("".join(json.dumps(row) + "\n" for row in gcp), encoding="utf-8")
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


def test_model_misuse_on_azure_and_google(detected: list[StoredAlert]) -> None:
    # The chatbot, the pipeline and the administrator's single call stay quiet.
    assert _values(detected, "TW-AI-001", "ip") == {"203.0.113.80", "203.0.113.81"}
    # On Azure the person who listed the key is named, not the account.
    assert "dev@example.test" in _values(detected, "TW-AI-001", "user")


def test_gcp_stages_from_a_new_network(detected: list[StoredAlert]) -> None:
    # The owner grant and the sink deletion are sensitive; the office's routine grant is not.
    assert _values(detected, "TW-STAGE-001", "ip") == {"203.0.113.81"}
