"""How a record is filed: its product, service and category, and its outcome."""

from __future__ import annotations

from pathlib import Path

import pytest

from huntwright.ingest.normalize import normalize_events

ELASTIC = {"@timestamp": "2026-12-07T09:00:00Z", "event": {"action": "something-happened"}, "message": "m"}


@pytest.mark.parametrize(
    ("dataset", "kind"),
    [
        ("sysmon.operational", ("windows", "sysmon", "process")),
        ("windows.security", ("windows", "security", "host")),
        ("defender.events", ("windows", "defender", "host")),
        ("defender.alerts", ("defender", "alert", "alert")),
        ("system.syslog", ("linux", "syslog", "host")),
        ("system.auth", ("linux", "auth", "authentication")),
        ("auditd.log", ("linux", "auditd", "host")),
        ("falco.alerts", ("falco", "events", "alert")),
        ("azure.signinlogs", ("entra", "signinlogs", "authentication")),
        ("azure.auditlogs", ("entra", "auditlogs", "iam")),
        ("azure.activitylogs", ("azure", "activitylogs", "cloud")),
        ("azure.graphactivitylogs", ("azure", "graph", "cloud")),
        ("azure.application_gateway", ("web", "applicationgateway", "web")),
        ("iis.access", ("web", "iis", "web")),
        ("k8s.audit", ("k8s", "audit", "iam")),
        ("github.audit", ("github", "audit", "iam")),
        # A stream nothing else claims keeps its own name as the service.
        ("custom.thing", ("elastic", "thing", "other")),
    ],
)
def test_an_elastic_stream_is_filed_by_its_dataset_name(dataset: str, kind: tuple[str, str, str]) -> None:
    (event,) = normalize_events(dict(ELASTIC), Path(f"logs-{dataset}-default.ndjson"), 1)
    assert (event.log_product, event.log_service, event.event_category) == kind


def test_an_entra_audit_document_from_elastic_names_who_did_it() -> None:
    by_user = {
        **ELASTIC,
        "azure": {
            "auditlogs": {
                "InitiatedBy": {"user": {"userPrincipalName": "ada@example.test", "ipAddress": "203.0.113.9"}},
                "Identity": "someone else",
            }
        },
    }
    # Filed as an Entra audit record by its content, whatever the stream is called.
    (event,) = normalize_events(by_user, Path("logs-custom-default.ndjson"), 1)
    assert (event.log_product, event.log_service, event.event_category) == ("entra", "auditlogs", "iam")
    assert (event.user_name, event.source_ip) == ("ada@example.test", "203.0.113.9")
    by_app = {**ELASTIC, "azure": {"auditlogs": {"initiatedBy": {"app": {"displayName": "Sync App"}}}}}
    assert normalize_events(by_app, Path("logs-custom-default.ndjson"), 1)[0].user_name == "Sync App"
    by_identity = {**ELASTIC, "azure": {"auditlogs": {"identity": "ops@example.test"}}}
    assert normalize_events(by_identity, Path("logs-custom-default.ndjson"), 1)[0].user_name == "ops@example.test"


@pytest.mark.parametrize(
    ("fields", "outcome"),
    [
        ({"ResultType": "0"}, "success"),
        ({"ResultType": "50126"}, "failure"),
        ({"ResultType": "Completed successfully"}, "success"),
        ({"ResultType": "Access denied by policy"}, "failure"),
        ({"ResultType": "pending"}, "unknown"),
        # With no result field, the action's own wording decides.
        ({"ActionType": "LogonFailed"}, "failure"),
        ({"ActionType": "Blocked"}, "failure"),
        ({"Action": "Allow"}, "success"),
        ({"ActionType": "Other"}, "unknown"),
    ],
)
def test_outcome_is_read_from_the_result_then_the_action(fields: dict[str, str], outcome: str) -> None:
    record = {"TimeGenerated": "2026-12-07T09:00:00Z", "OperationName": "op", **fields}
    (event,) = normalize_events(record, Path("Custom.jsonl"), 1)
    assert event.event_outcome == outcome
