"""Community Sigma rules for Google Cloud and Google Workspace audit logs, run on the shapes
those logs come in. Every record here is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0)
CODE = "Synth" + "Value9x"
AUDIT_TYPE = "type.googleapis.com/google.cloud.audit.AuditLog"


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def _write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def _audit(minute: int, user: str, service: str, method: str, resource: str, **payload: object) -> dict:
    """A Cloud Logging audit log entry as a log sink or `gcloud logging read` exports it."""
    return {
        "logName": "projects/demo-project/logs/cloudaudit.googleapis.com%2Factivity",
        "timestamp": _iso(T0 + timedelta(minutes=minute)),
        "severity": "NOTICE",
        "resource": {"type": resource, "labels": {"project_id": "demo-project"}},
        "protoPayload": {
            "@type": AUDIT_TYPE,
            "serviceName": service,
            "methodName": method,
            "resourceName": f"projects/demo-project/{resource}",
            "authenticationInfo": {"principalEmail": user},
            "requestMetadata": {"callerIp": "203.0.113.9"},
            **payload,
        },
    }


def _cloud_audits() -> list[dict]:
    return [
        _audit(0, "alex@corp.example", "compute.googleapis.com", "v1.compute.firewalls.delete", "gce_firewall_rule"),
        _audit(1, "blair@corp.example", "k8s.io", "io.k8s.core.v1.secrets.delete", "k8s_cluster"),
        _audit(
            2,
            "casey@corp.example",
            "accesscontextmanager.googleapis.com",
            "google.identity.accesscontextmanager.v1.AccessContextManager.DeleteAccessPolicy",
            "audited_resource",
            authorizationInfo=[{"permission": "accesscontextmanager.accessPolicies.delete", "granted": True}],
        ),
        _audit(
            3,
            "dee@corp.example",
            "accesscontextmanager.googleapis.com",
            "google.identity.accesscontextmanager.v1.AccessContextManager.DeleteAccessPolicy",
            "audited_resource",
            status={"code": 7, "message": "Permission denied"},
            authorizationInfo=[{"permission": "accesscontextmanager.accessPolicies.delete", "granted": False}],
        ),
    ]


def _reports(minute: int, user: str, application: str, name: str, parameters: list[dict]) -> dict:
    """An activity as the Admin SDK Reports API returns it."""
    return {
        "kind": "admin#reports#activity",
        "id": {"time": _iso(T0 + timedelta(minutes=minute)), "applicationName": application, "customerId": "C0demo"},
        "actor": {"email": user, "profileId": "100000000000000000001"},
        "ipAddress": "198.51.100.7",
        "events": [{"type": "SECURITY_SETTINGS", "name": name, "parameters": parameters}],
    }


def _workspace_reports() -> list[dict]:
    return [
        _reports(
            10,
            "erin@corp.example",
            "admin",
            "ENFORCE_STRONG_AUTHENTICATION",
            [{"name": "ORG_UNIT_NAME", "value": "corp"}, {"name": "NEW_VALUE", "value": "false"}],
        ),
        _reports(
            11,
            "finn@corp.example",
            "admin",
            "CHANGE_APPLICATION_SETTING",
            [
                {"name": "APPLICATION_NAME", "value": "Security"},
                {"name": "SETTING_NAME", "value": "ContextAwareAccess AccessLevels"},
                {"name": "NEW_VALUE", "value": CODE},
            ],
        ),
        _reports(12, "gale@corp.example", "login", "suspicious_login", [{"name": "login_type", "value": "google"}]),
    ]


def _workspace_in_cloud_logging() -> list[dict]:
    """Workspace audit entries shared to Cloud Logging, with the Reports API event inside."""
    admin = _audit(
        20,
        "hale@corp.example",
        "admin.googleapis.com",
        "google.admin.AdminService.changeTwoStepVerificationEnforcement",
        "audited_resource",
        metadata={
            "event": [
                {
                    "eventName": "ENFORCE_STRONG_AUTHENTICATION",
                    "eventType": "SECURITY_SETTINGS",
                    "parameter": [{"name": "NEW_VALUE", "type": "TYPE_STRING", "value": "false"}],
                }
            ]
        },
    )
    login = _audit(
        21,
        "ivy@corp.example",
        "login.googleapis.com",
        "google.login.LoginService.govAttackWarning",
        "audited_resource",
        metadata={"event": [{"eventName": "gov_attack_warning", "eventType": "login"}]},
    )
    return [admin, login]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("gcp")
    logs = root / "logs"
    _write(logs / "gcp-audit.json", [*_cloud_audits(), *_workspace_in_cloud_logging()])
    _write(logs / "workspace-reports.json", _workspace_reports())
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, service: str, selection: dict[str, object]) -> list[str]:
    raw = {"title": "gcp sample", "id": "tw-test-gcp", "level": "high"}
    raw["logsource"] = {"product": "gcp", "service": service}
    raw["detection"] = {"selection": selection, "condition": "selection"}
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT user_name FROM events_deduped WHERE {rule.where_sql} ORDER BY user_name", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def test_audit_method_names_match_without_case(store: CaseStore) -> None:
    selection = {"gcp.audit.method_name": ["v*.Compute.Firewalls.Delete", "io.k8s.core.v*.secrets.delete"]}
    assert _users(store, "gcp.audit", selection) == ["alex@corp.example", "blair@corp.example"]


def test_audit_resource_type_and_log_name(store: CaseStore) -> None:
    selection = {
        "data.protoPayload.resource.type": "k8s_cluster",
        "data.protoPayload.logName": ["cloudaudit.googleapis.com/activity", "cloudaudit.googleapis.com%2Factivity"],
        "data.protoPayload.methodName": "io.k8s.core.v1.secrets.delete",
    }
    assert _users(store, "gcp.audit", selection) == ["blair@corp.example"]


def test_audit_permission_checks(store: CaseStore) -> None:
    selection = {
        "data.protoPayload.authorizationInfo.permission": ["accesscontextmanager.accessPolicies.delete"],
        "data.protoPayload.serviceName": "accesscontextmanager.googleapis.com",
    }
    assert _users(store, "gcp.audit", selection) == ["casey@corp.example", "dee@corp.example"]
    granted = {**selection, "data.protoPayload.authorizationInfo.granted": "true"}
    assert _users(store, "gcp.audit", granted) == ["casey@corp.example"]


def test_workspace_admin_events_from_both_exports(store: CaseStore) -> None:
    selection = {"eventService": "admin.googleapis.com", "eventName": "ENFORCE_STRONG_AUTHENTICATION"}
    users = ["erin@corp.example", "hale@corp.example"]
    assert _users(store, "google_workspace.admin", selection) == users
    assert _users(store, "google_workspace.admin", {**selection, "new_value": "false"}) == users


def test_workspace_setting_name_kept_but_not_its_value(store: CaseStore) -> None:
    selection = {"eventName": "CHANGE_APPLICATION_SETTING", "setting_name|startswith": "ContextAwareAccess"}
    assert _users(store, "google_workspace.admin", selection) == ["finn@corp.example"]
    # A new setting value other than on or off can be a key or a certificate.
    rows = store.execute("SELECT extra FROM events WHERE user_name = 'finn@corp.example'").fetchall()
    assert rows and all(CODE not in str(row[0]) for row in rows)


def test_workspace_login_events_from_both_exports(store: CaseStore) -> None:
    selection = {
        "protoPayload.serviceName": "login.googleapis.com",
        "protoPayload.metadata.event.eventName": ["suspicious_login", "gov_attack_warning"],
    }
    assert _users(store, "google_workspace.login", selection) == ["gale@corp.example", "ivy@corp.example"]


def test_services_keep_their_own_records(store: CaseStore) -> None:
    everyone = {"eventName|contains": "_"}
    assert "gale@corp.example" not in _users(store, "google_workspace.admin", everyone)
    assert "erin@corp.example" not in _users(store, "google_workspace.login", everyone)
    assert "erin@corp.example" not in _users(store, "gcp.audit", {"gcp.audit.method_name|contains": "."})


def test_other_workspace_applications_read_the_reports_api_only(store: CaseStore) -> None:
    # Google APIs other than admin and login log their own calls under the same host, so a
    # Cloud Logging entry from drive.googleapis.com is not a Workspace Drive audit record.
    raw = {
        "title": "drive",
        "logsource": {"product": "gcp", "service": "google_workspace.drive"},
        "detection": {"selection": {"eventName|contains": "_"}, "condition": "selection"},
    }
    rule = compile_rule(raw)
    assert "cloud_service" not in rule.where_sql


@pytest.mark.parametrize("service", ["gcp.compute", "google_workspace.", "google_workspace.adm'in"])
def test_unknown_gcp_services_are_refused(service: str) -> None:
    raw = {
        "title": "gcp service",
        "logsource": {"product": "gcp", "service": service},
        "detection": {"selection": {"eventName": "x"}, "condition": "selection"},
    }
    with pytest.raises(RuleError, match="unsupported log source"):
        compile_rule(raw)


def test_gcp_names_do_not_apply_to_other_logs() -> None:
    for field in ("gcp.audit.method_name", "eventService", "setting_name"):
        raw = {
            "title": "other product",
            "logsource": {"product": "linux"},
            "detection": {"selection": {field: "x"}, "condition": "selection"},
        }
        with pytest.raises(RuleError):
            compile_rule(raw)
