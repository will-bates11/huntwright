"""Community Sigma rules for Microsoft 365, run on Unified Audit Log records from the
Management API and from Sentinel's OfficeActivity table. Every record here is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0)
SECRET = "Synth" + "Value9x"
TOKEN_APP = "9ba1a5c7-f17a-4de9-a1f1-6178c8d51223"
GRAPH = "00000003-0000-0000-c000-000000000000"
INTUNE = "0000000a-0000-0000-c000-000000000000"


def _record(minute: int, user: str, workload: str, operation: str, record_type: int, **fields: object) -> dict:
    return {
        "CreationTime": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%S"),
        "Id": f"6f1c2a4e-0000-4000-8000-{minute:012d}",
        "Operation": operation,
        "OrganizationId": "5b1d7c3e-0000-4000-8000-000000000001",
        "RecordType": record_type,
        "UserId": f"{user}@corp.example",
        "Workload": workload,
        "ClientIP": "203.0.113.20",
        **fields,
    }


def _sign_in(minute: int, user: str, resource: str) -> dict:
    return _record(
        minute,
        user,
        "AzureActiveDirectory",
        "UserLoggedIn",
        15,
        ApplicationId=TOKEN_APP,
        ObjectId=resource,
        ResultStatus="Success",
        ExtendedProperties=[
            {"Name": "RequestType", "Value": "Cmsi:Cmsi"},
            {"Name": "ResultStatusDetail", "Value": "Success"},
        ],
    )


def _records() -> list[dict]:
    return [
        _sign_in(0, "alex", GRAPH),
        # Intune enrollment uses the same client, and the rule leaves it out.
        _sign_in(1, "blair", INTUNE),
        _record(2, "casey", "AzureActiveDirectory", "Disable Strong Authentication.", 8, ResultStatus="Success"),
        _record(
            3,
            "dee",
            "ThreatIntelligence",
            "TIMailData",
            28,
            Directionality="Inbound",
            DeliveryAction="Delivered",
            Subject=f"Invoice {SECRET}",
        ),
        _record(4, "erin", "ThreatIntelligence", "TIMailData", 28, Directionality="Inbound", DeliveryAction="Blocked"),
        _record(
            5,
            "finn",
            "Exchange",
            "Add-FederatedDomain",
            1,
            ResultStatus="True",
            Parameters=[{"Name": "DomainName", "Value": "partner.example.com"}],
        ),
        _record(
            6,
            "gale",
            "SecurityComplianceCenter",
            "AlertTriggered",
            40,
            AlertId="1f0e2d3c-0000-4000-8000-000000000006",
            Name="Suspicious inbox forwarding",
            Status="Active",
            Severity="High",
            Source="Office 365 Security & Compliance",
            Category="ThreatManagement",
            ResultStatus="Succeeded",
        ),
        # A later update to the same alert, which must not read as raising it again.
        _record(
            7,
            "hale",
            "SecurityComplianceCenter",
            "AlertUpdated",
            40,
            AlertId="1f0e2d3c-0000-4000-8000-000000000006",
            Name="Suspicious inbox forwarding",
            Status="Resolved",
            ResultStatus="Succeeded",
        ),
        _record(
            8,
            "ivy",
            "SecurityComplianceCenter",
            "New-ComplianceSearchAction",
            18,
            ResultStatus="True",
            Parameters=(
                f'-SearchName "{SECRET} hold" -Export "True" -Format "FxStream" '
                '-ExchangeArchiveFormat "PerUserPst" -Scope "IndexedItemsOnly"'
            ),
        ),
        _record(
            9,
            "jo",
            "SecurityComplianceCenter",
            "New-ComplianceSearchAction",
            18,
            ResultStatus="True",
            Parameters=f'-SearchName "{SECRET}" -Preview "True"',
        ),
        # Some exports write the parameters as a name and value list.
        _record(
            10,
            "lee",
            "SecurityComplianceCenter",
            "New-ComplianceSearchAction",
            18,
            ResultStatus="True",
            Parameters=[
                {"Name": "SearchName", "Value": SECRET},
                {"Name": "Purge", "Value": True},
                {"Name": "PurgeType", "Value": "HardDelete"},
            ],
        ),
    ]


def _office_activity() -> list[dict]:
    # Sentinel's OfficeActivity table names the workload OfficeWorkload.
    return [
        {
            "TimeGenerated": (T0 + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "OfficeWorkload": "Exchange",
            "Operation": "Add-FederatedDomain",
            "ResultStatus": "True",
            "UserId": "kai@corp.example",
            "RecordType": "ExchangeAdmin",
            "ClientIP": "203.0.113.21",
        }
    ]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("m365")
    logs = root / "logs"
    logs.mkdir()
    (logs / "m365-ual.json").write_text(json.dumps(_records()), encoding="utf-8")
    (logs / "officeactivity.json").write_text(json.dumps(_office_activity()), encoding="utf-8")
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, service: str | None, detection: dict[str, object]) -> list[str]:
    raw = {"title": "m365 sample", "id": "tw-test-m365", "level": "high"}
    raw["logsource"] = {"product": "m365", "service": service} if service else {"product": "m365"}
    raw["detection"] = detection
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT user_name FROM events_deduped WHERE {rule.where_sql} ORDER BY user_name", rule.params
    ).fetchall()
    return [str(row[0]).split("@")[0] for row in rows]


def _select(selection: dict[str, object]) -> dict[str, object]:
    return {"selection": selection, "condition": "selection"}


def test_audit_covers_the_whole_log(store: CaseStore) -> None:
    everyone = _users(store, "audit", _select({"Operation": ["UserLoggedIn", "Add-FederatedDomain"]}))
    # Sign-ins and directory changes are filed under entra, and still read as the log.
    assert everyone == ["alex", "blair", "finn", "kai"]
    assert _users(store, "audit", _select({"Operation|contains": "Disable Strong Authentication."})) == ["casey"]


def test_product_without_a_service_reads_every_record(store: CaseStore) -> None:
    assert _users(store, None, _select({"Operation": ["UserLoggedIn", "TIMailData"]})) == [
        "alex",
        "blair",
        "dee",
        "erin",
    ]


def test_token_broker_sign_in(store: CaseStore) -> None:
    detection = {
        "selection": {
            "Operation": "UserLoggedIn",
            "ApplicationId": TOKEN_APP,
            "ResultStatus": "Success",
            "RequestType": "Cmsi:Cmsi",
        },
        "filter_main_intune": {"ObjectId": INTUNE},
        "condition": "selection and not 1 of filter_main_*",
    }
    assert _users(store, "audit", detection) == ["alex"]


def test_mail_delivered_past_threat_protection(store: CaseStore) -> None:
    detection = {
        "selection": {"Workload": "ThreatIntelligence", "Operation": "TIMailData", "Directionality": "Inbound"},
        "filter_main_blocked": {"DeliveryAction": "Blocked"},
        "condition": "selection and not 1 of filter_main_*",
    }
    assert _users(store, "audit", detection) == ["dee"]


def test_exchange_cmdlets_from_both_exports(store: CaseStore) -> None:
    selection = {"eventSource": "Exchange", "eventName": "Add-FederatedDomain", "status": "success"}
    assert _users(store, "exchange", _select(selection)) == ["finn", "kai"]
    # The exchange service is the Exchange workload alone.
    assert _users(store, "exchange", _select({"Operation": "TIMailData"})) == []


@pytest.mark.parametrize("service", ["threat_management", "threat_detection"])
def test_alerts_by_policy_name(store: CaseStore, service: str) -> None:
    selection = {
        "eventSource": "SecurityComplianceCenter",
        "eventName": "Suspicious inbox forwarding",
        "status": "success",
    }
    assert _users(store, service, _select(selection)) == ["gale"]
    assert _users(store, service, _select({"Operation": "UserLoggedIn"})) == []


def test_compliance_search_export_payload(store: CaseStore) -> None:
    export = {
        "eventSource": "SecurityComplianceCenter",
        "Payload|contains|all": ["New-ComplianceSearchAction", "Export", "pst"],
    }
    assert _users(store, "threat_management", _select(export)) == ["ivy"]
    # Search names are not kept, only the cmdlet's parameter names and option values.
    assert _users(store, "threat_management", _select({"Payload|contains": "SearchName"})) == ["ivy", "jo", "lee"]
    assert _users(store, "threat_management", _select({"Payload|contains": SECRET})) == []


def test_other_services_are_refused() -> None:
    raw = {
        "title": "m365 sample",
        "id": "tw-test-m365",
        "logsource": {"product": "m365", "service": "sharepoint"},
        "detection": _select({"Operation": "FileDownloaded"}),
    }
    with pytest.raises(RuleError, match="unsupported log source m365/sharepoint"):
        compile_rule(raw)


def test_secrets_are_not_stored(store: CaseStore) -> None:
    extras = [json.loads(row[0] or "{}") for row in store.execute("SELECT extra FROM events").fetchall()]
    assert extras
    assert all(SECRET not in json.dumps(extra) for extra in extras)
    payloads = [extra["Payload"] for extra in extras if "Payload" in extra]
    assert sorted(payloads) == [
        "New-ComplianceSearchAction -SearchName -Export True -Format FxStream -ExchangeArchiveFormat PerUserPst "
        "-Scope IndexedItemsOnly",
        "New-ComplianceSearchAction -SearchName -Preview True",
        "New-ComplianceSearchAction -SearchName -Purge True -PurgeType HardDelete",
    ]
