"""Office 365 audit records, Splunk's text rendering of Windows events, and the checks they feed.

Covers single-record JSON files, role and permission names in Unified Audit Log
directory records, Exchange cmdlet parameters, Splunk's text rendering of Windows
Security events, and the checks for mail forwarding, domain federation, application
owners, on-premises anchors, mailbox sweeps, RC4 tickets, DCSync and AMSI tampering.

Each attack has a benign look-alike that must stay quiet. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from tracewright.cli import main as cli_main
from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.read import ReadError, iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore
from tracewright.timeutil import parse_zone

DAY = datetime(2026, 12, 8, 0, 0, 0)
START = DAY + timedelta(hours=9)


def _read(path: Path) -> tuple[list[dict[str, object]], list[ReadError]]:
    records: list[dict[str, object]] = []
    errors: list[ReadError] = []
    for item in iter_records(path):
        if isinstance(item, ReadError):
            errors.append(item)
        else:
            records.append(item[1])
    return records, errors


def _ual(when: datetime, operation: str, user: str, **extra: object) -> dict:
    record: dict[str, object] = {
        "CreationTime": when.strftime("%Y-%m-%dT%H:%M:%S"),
        "Id": f"ual-{when.timestamp()}-{operation}-{user}",
        "Operation": operation,
        "RecordType": 8,
        "ResultStatus": "Success",
        "Workload": "AzureActiveDirectory",
        "UserId": user,
    }
    record.update(extra)
    return record


def _exchange(when: datetime, operation: str, user: str, parameters: object, **extra: object) -> dict:
    fields: dict[str, object] = {"Workload": "Exchange", "RecordType": 1, "Parameters": parameters}
    fields.update(extra)
    return _ual(when, operation, user, **fields)


def _modified(**values: str) -> list[dict[str, str]]:
    return [{"Name": name, "NewValue": value, "OldValue": ""} for name, value in values.items()]


def _audit(when: datetime, activity: str, actor: str, target: str, prop: str, value: str) -> dict:
    """An Entra directory audit record as Graph's directoryAudits export writes it."""
    return {
        "id": f"audit-{when.timestamp()}-{actor}",
        "activityDateTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "activityDisplayName": activity,
        "category": "UserManagement",
        "result": "success",
        "initiatedBy": {"user": {"userPrincipalName": actor, "ipAddress": "198.51.100.60"}},
        "targetResources": [
            {
                "type": "User",
                "userPrincipalName": target,
                "modifiedProperties": [{"displayName": prop, "oldValue": None, "newValue": value}],
            }
        ],
    }


def _text_event(when: datetime, code: str, body: str, computer: str = "dc01.example.test") -> str:
    """One event as Splunk's Windows forwarder renders it in text."""
    stamp = when.strftime("%m/%d/%Y %I:%M:%S %p")
    return (
        f"{stamp}\nLogName=Security\nEventCode={code}\nEventType=0\nComputerName={computer}\n"
        f"SourceName=Microsoft Windows security auditing.\nType=Information\nRecordNumber=1\n"
        f"Keywords=Audit Success\nMessage={body}\n"
    )


def _ticket_body(account: str, service: str, encryption: str = "0x17") -> str:
    return (
        "A Kerberos service ticket was requested.\n\n"
        "Account Information:\n"
        f"\tAccount Name:\t\t{account}@EXAMPLE.TEST\n"
        "\tAccount Domain:\t\tEXAMPLE.TEST\n\n"
        "Service Information:\n"
        f"\tService Name:\t\t{service}\n\n"
        "Network Information:\n"
        "\tClient Address:\t\t::ffff:10.0.0.50\n"
        "\tClient Port:\t\t50123\n\n"
        "Additional Information:\n"
        "\tTicket Options:\t\t0x40810000\n"
        f"\tTicket Encryption Type:\t{encryption}\n"
        "\tFailure Code:\t\t0x0\n"
    )


def _replication_body(account: str) -> str:
    return (
        "An operation was performed on an object.\n\n"
        "Subject :\n"
        f"\tAccount Name:\t\t{account}\n"
        "\tAccount Domain:\t\tEXAMPLE\n\n"
        "Object:\n"
        "\tObject Server:\t\tDS\n"
        "\tObject Type:\t\tdomainDNS\n\n"
        "Operation:\n"
        "\tOperation Type:\t\tObject Access\n"
        "\tAccess Mask:\t\t0x100\n"
        "\tProperties:\t\tControl Access\n"
        "\t\tReplicating Directory Changes All\n"
        "\tdomainDNS\n\n"
        "Additional Information:\n"
        "\tParameter 1:\t\t-\n"
    )


def _script_block(when: datetime, host: str, script: str) -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-PowerShell'/><EventID>4104</EventID>"
        f"<TimeCreated SystemTime='{when.strftime('%Y-%m-%dT%H:%M:%S')}.0000000Z'/>"
        "<EventRecordID>1</EventRecordID><Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
        f"<Computer>{host}</Computer></System><EventData><Data Name='MessageNumber'>1</Data>"
        f"<Data Name='ScriptBlockText'>{script}</Data></EventData></Event>"
    )


# Reading


def test_single_record_with_nested_lists_is_one_record(tmp_path: Path) -> None:
    # The management API writes one record per file in some exports. Its own lists
    # (ExtendedProperties, ModifiedProperties) are part of it, not a list of records.
    path = tmp_path / "audit.log"
    record = _ual(
        DAY,
        "Add app role assignment to service principal.",
        "ServicePrincipal_00000000-0000-4000-8000-000000000002",
        ExtendedProperties=[{"Name": "extendedAuditEventCategory", "Value": "ServicePrincipal"}],
        ModifiedProperties=_modified(**{"AppRole.Value": "RoleManagement.ReadWrite.Directory"}),
    )
    path.write_text(json.dumps(record), encoding="utf-8")
    records, errors = _read(path)
    assert errors == []
    assert [item["Operation"] for item in records] == ["Add app role assignment to service principal."]


def test_value_wrapper_still_lists_records(tmp_path: Path) -> None:
    path = tmp_path / "graph.json"
    path.write_text(json.dumps({"@odata.context": "x", "value": [{"a": 1}, {"a": 2}]}), encoding="utf-8")
    records, errors = _read(path)
    assert [item["a"] for item in records] == [1, 2]
    assert errors == []


def test_unrecognized_log_file_is_reported_not_parsed(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    # Text with no time and level on its lines is in no format Tracewright reads.
    path.write_text("worker started\nworker ready\n", encoding="utf-8")
    records, errors = _read(path)
    assert records == []
    assert [error.error for error in errors] == ["unrecognized_format"]


def test_line_delimited_json_after_blank_lines(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text('\n\n{"a": 1}\n{"a": 2}\n', encoding="utf-8")
    records, errors = _read(path)
    assert [item["a"] for item in records] == [1, 2]
    assert errors == []


def test_json_values_after_a_json_array_are_read(tmp_path: Path) -> None:
    # This used to read only the array and report the object after it as trailing data.
    # Values one after another are now each read, so joined exports lose nothing.
    path = tmp_path / "events.json"
    path.write_text('[{"a": 1}]\n{"a": 2}\n', encoding="utf-8")
    records, errors = _read(path)
    assert [item["a"] for item in records] == [1, 2]
    assert errors == []


def test_content_after_a_json_value_that_is_not_json_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "events.json"
    path.write_text('[{"a": 1}]\n{"Records": [{"a": 2}]}\nnot json\n{"a": 3}\n', encoding="utf-8")
    records, errors = _read(path)
    assert [item["a"] for item in records] == [1, 2]
    assert [(error.line_no, error.error) for error in errors] == [(3, "trailing_data")]


def test_splunk_text_ticket_fields(tmp_path: Path) -> None:
    path = tmp_path / "windows-security.log"
    path.write_text(_text_event(START, "4769", _ticket_body("alex", "svc-sql")), encoding="utf-8")
    records, errors = _read(path)
    assert errors == []
    assert len(records) == 1
    record = records[0]
    assert record["EventID"] == "4769"
    assert record["Channel"] == "Security"
    assert record["Computer"] == "dc01.example.test"
    assert record["TargetUserName"] == "alex@EXAMPLE.TEST"
    assert record["ServiceName"] == "svc-sql"
    assert record["TicketEncryptionType"] == "0x17"
    assert record["Status"] == "0x0"
    assert record["TimeGenerated"] == START.strftime("%Y-%m-%dT%H:%M:%SZ")
    event = normalize(record, path, 1)
    assert event is not None
    assert event.event_code == "4769"
    assert event.user_name == "alex"
    assert event.event_outcome == "success"


def test_splunk_text_sections_and_continued_values(tmp_path: Path) -> None:
    path = tmp_path / "windows-security.log"
    path.write_text(_text_event(START, "4662", _replication_body("operator")), encoding="utf-8")
    records, errors = _read(path)
    assert errors == []
    record = records[0]
    # Account Name under Subject is the subject, not the target.
    assert record["SubjectUserName"] == "operator"
    assert "TargetUserName" not in record
    # The rights listed under Properties continue on the lines below it.
    assert record["Properties"] == "Control Access Replicating Directory Changes All domainDNS"
    assert "Replicating Directory Changes All" in str(record["EventData"])


def test_splunk_text_without_event_code_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "windows-security.log"
    text = _text_event(START, "4769", _ticket_body("alex", "svc-sql")).replace("EventCode=4769\n", "")
    path.write_text(text, encoding="utf-8")
    records, errors = _read(path)
    assert records == []
    assert [error.error for error in errors] == ["winevent_text_no_event_id"]


def test_splunk_text_oversized_event_is_skipped(tmp_path: Path) -> None:
    path = tmp_path / "windows-security.log"
    huge = "\n".join(f"\tLine{index}:\t\tvalue" for index in range(6000))
    text = _text_event(START, "4662", huge) + _text_event(START, "4769", _ticket_body("alex", "svc-sql"))
    path.write_text(text, encoding="utf-8")
    records, errors = _read(path)
    assert [error.error for error in errors] == ["line_too_large"]
    assert [item["EventID"] for item in records] == ["4769"]


# Normalizing


def test_ual_role_names_become_the_target_resource() -> None:
    record = _ual(
        DAY,
        "Add member to role.",
        "admin@example.com",
        ObjectId="newadmin@example.com",
        ModifiedProperties=_modified(
            **{
                "Role.ObjectID": "00000000-0000-4000-8000-000000000003",
                "Role.DisplayName": "Company Administrator",
                "Role.WellKnownObjectName": "TenantAdmins",
            }
        ),
    )
    event = normalize(record, Path("audit.json"), 1)
    assert event is not None
    assert event.target_resource == "Company Administrator; TenantAdmins"
    assert event.target_user_name == "newadmin@example.com"


def test_ual_other_property_values_are_not_copied() -> None:
    record = _ual(
        DAY,
        "Update application - Certificates and secrets management",
        "admin@example.com",
        ModifiedProperties=_modified(KeyDescription="[secret-material]", **{"Application.DisplayName": "Payroll"}),
    )
    event = normalize(record, Path("audit.json"), 1)
    assert event is not None
    assert event.target_resource == "Payroll"
    assert "secret-material" not in (event.message or "")


def test_ual_domain_name_is_read_only_for_domain_operations() -> None:
    added = normalize(
        _ual(DAY, "Add unverified domain.", "admin@example.com", ModifiedProperties=_modified(Name='["new.example"]')),
        Path("audit.json"),
        1,
    )
    renamed = normalize(
        _ual(DAY, "Update group.", "admin@example.com", ModifiedProperties=_modified(Name='["Finance"]')),
        Path("audit.json"),
        2,
    )
    assert added is not None and renamed is not None
    assert added.target_resource == "new.example"
    assert renamed.target_resource != "Finance"


def test_exchange_parameters_keep_names_with_values() -> None:
    # Splunk writes the list with single quotes; the API writes JSON.
    quoted = (
        "[{'Name': 'ForwardingSmtpAddress', 'Value': 'smtp:out@example.net'}, {'Name': 'Identity', 'Value': 'pat'}]"
    )
    turned_off = "[{'Name': 'ForwardingSmtpAddress', 'Value': ''}, {'Name': 'Identity', 'Value': 'pat'}]"
    listed = [{"Name": "BlindCopyTo", "Value": "out@example.net"}, {"Name": "Comments", "Value": ""}]
    on = normalize(_exchange(DAY, "Set-Mailbox", "admin@example.com", quoted), Path("a.json"), 1)
    off = normalize(_exchange(DAY, "Set-Mailbox", "admin@example.com", turned_off), Path("a.json"), 2)
    rule = normalize(_exchange(DAY, "New-TransportRule", "admin@example.com", listed), Path("a.json"), 3)
    assert on is not None and off is not None and rule is not None
    # A forwarding parameter adds the domain mail goes to, listed first.
    assert on.target_resource == "ForwardingSmtpAddress:example.net, ForwardingSmtpAddress, Identity"
    assert off.target_resource == "Identity"
    assert rule.target_resource == "BlindCopyTo:example.net, BlindCopyTo"
    # Values (addresses, rule text) are not kept.
    assert "out@" not in (on.target_resource or "") + (rule.target_resource or "")


def test_mailbox_owner_is_the_target_user() -> None:
    record = _exchange(
        DAY, "MailItemsAccessed", "pat@example.com", None, MailboxOwnerUPN="lee@example.com", AppId="app-1"
    )
    event = normalize(record, Path("audit.json"), 1)
    assert event is not None
    assert event.target_user_name == "lee@example.com"


# Detection


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    logs = tmp_path_factory.mktemp("logs")
    when = START
    ual: list[dict] = [
        # Global administrator under its older name, and a read-only role that stays quiet.
        _ual(
            when,
            "Add member to role.",
            "attacker@example.com",
            ObjectId="mule@example.com",
            ModifiedProperties=_modified(**{"Role.DisplayName": "Company Administrator"}),
        ),
        _ual(
            when,
            "Add member to role.",
            "admin@example.com",
            ObjectId="reader@example.com",
            ModifiedProperties=_modified(**{"Role.DisplayName": "Message Center Reader"}),
        ),
        # Every-mailbox permission, and a read-only one that stays quiet.
        _ual(
            when,
            "Add app role assignment to service principal.",
            "admin@example.com",
            ModifiedProperties=_modified(**{"AppRole.Value": "full_access_as_app"}),
        ),
        _ual(
            when,
            "Add app role assignment to service principal.",
            "admin@example.com",
            ModifiedProperties=_modified(**{"AppRole.Value": "User.Read.All"}),
        ),
        # Domains.
        _ual(
            when, "Add unverified domain.", "attacker@example.com", ModifiedProperties=_modified(Name='["x.example"]')
        ),
        _ual(when + timedelta(minutes=5), "Set domain authentication.", "attacker@example.com"),
        # An owner added by someone else, and a creator who becomes owner of their own app.
        _ual(
            when,
            "Add owner to application.",
            "attacker@example.com",
            ObjectId="helper@example.com",
            ModifiedProperties=_modified(**{"Application.DisplayName": "Payroll"}),
        ),
        _ual(
            when,
            "Add owner to application.",
            "dev@example.com",
            ObjectId="dev@example.com",
            ModifiedProperties=_modified(**{"Application.DisplayName": "DevTool"}),
        ),
    ]
    # Exchange: forwarding turned on and off, a forwarding mail flow rule and a plain one,
    # a forwarding inbox rule and a filing rule.
    ual.extend(
        [
            _exchange(
                when,
                "Set-Mailbox",
                "attacker@example.com",
                "[{'Name': 'ForwardingSmtpAddress', 'Value': 'smtp:out@example.net'}]",
                ObjectId="victim",
            ),
            _exchange(
                when, "Set-Mailbox", "admin@example.com", "[{'Name': 'ForwardingAddress', 'Value': ''}]", ObjectId="old"
            ),
            _exchange(
                when,
                "New-TransportRule",
                "attacker@example.com",
                [{"Name": "BlindCopyTo", "Value": "out@example.net"}, {"Name": "Name", "Value": "Archive"}],
            ),
            _exchange(
                when,
                "New-TransportRule",
                "admin@example.com",
                [{"Name": "Name", "Value": "Disclaimer"}, {"Name": "ApplyHtmlDisclaimerText", "Value": "Sent by us"}],
            ),
            _exchange(
                when,
                "New-InboxRule",
                "victim@example.com",
                [{"Name": "ForwardTo", "Value": "out@example.net"}, {"Name": "Name", "Value": "r1"}],
            ),
            _exchange(
                when,
                "New-InboxRule",
                "staff@example.com",
                [{"Name": "MoveToFolder", "Value": "Newsletters"}, {"Name": "Name", "Value": "r2"}],
            ),
            # Hiding rules: words, mark as read and an RSS folder; and a delete rule.
            _exchange(
                when,
                "New-InboxRule",
                "bec@example.com",
                [
                    {"Name": "Name", "Value": "."},
                    {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;wire"},
                    {"Name": "MoveToFolder", "Value": ":\\RSS Subscriptions"},
                    {"Name": "MarkAsRead", "Value": True},
                ],
            ),
            _exchange(
                when,
                "Set-InboxRule",
                "bec2@example.com",
                "[{'Name': 'Identity', 'Value': 'r9'}, {'Name': 'DeleteMessage', 'Value': True}]",
            ),
            # Mark as read with no words is a user tidying a newsletter: plain.
            _exchange(
                when,
                "New-InboxRule",
                "staff2@example.com",
                [{"Name": "From", "Value": "news@example.org"}, {"Name": "MarkAsRead", "Value": True}],
            ),
            # Moving one sender's mail into an ordinary folder is the commonest user rule: no alert.
            _exchange(
                when,
                "New-InboxRule",
                "staff3@example.com",
                [
                    {"Name": "Name", "Value": "Vendor mail"},
                    {"Name": "From", "Value": "billing@example.org"},
                    {"Name": "MoveToFolder", "Value": "Vendors"},
                ],
            ),
        ]
    )
    # One application reading six mailboxes, and another reading three.
    for index in range(6):
        ual.append(
            _exchange(
                when + timedelta(minutes=index),
                "MailItemsAccessed",
                f"user{index}@example.com",
                None,
                RecordType=50,
                MailboxOwnerUPN=f"user{index}@example.com",
                AppId="app-sweep",
            )
        )
    for index in range(3):
        ual.append(
            _exchange(
                when + timedelta(minutes=index),
                "MailItemsAccessed",
                f"staff{index}@example.com",
                None,
                RecordType=50,
                MailboxOwnerUPN=f"staff{index}@example.com",
                AppId="app-outlook",
            )
        )
    (logs / "o365-management.json").write_text("".join(json.dumps(row) + "\n" for row in ual), encoding="utf-8")

    audits = [
        _audit(when, "Update user", "attacker@example.com", "ceo@example.com", "SourceAnchor", '["anchor-1"]'),
        _audit(when, "Update user", "Sync_DC01_0a1b2c@example.com", "new@example.com", "SourceAnchor", '["anchor-2"]'),
        _audit(when, "Update user", "admin@example.com", "pat@example.com", "Department", '["Finance"]'),
    ]
    (logs / "entra-audit.json").write_text(json.dumps({"value": audits}), encoding="utf-8")

    text = [
        # One account asks for an RC4 ticket for one user-run service.
        _text_event(when, "4769", _ticket_body("roaster", "svc-sql")),
        # Five accounts ask for RC4 tickets for one legacy service: left out.
        *(
            _text_event(when + timedelta(minutes=index), "4769", _ticket_body(f"user{index}", "svc-legacy"))
            for index in range(5)
        ),
        # The same account asking with AES is normal.
        _text_event(when, "4769", _ticket_body("staff", "svc-web", encryption="0x12")),
        # Replication rights used by a person, and by a domain controller.
        _text_event(when, "4662", _replication_body("operator")),
        _text_event(when, "4662", _replication_body("DC02$")),
    ]
    (logs / "windows-security.log").write_text("".join(text), encoding="utf-8")

    blocks = [
        _script_block(
            when,
            "ws-attack",
            "[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')"
            ".GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)",
        ),
        _script_block(when, "ws-admin", "Get-Service | Where-Object Status -eq 'Running'"),
    ]
    (logs / "powershell.xml").write_text("\n".join(blocks) + "\n", encoding="utf-8")

    db = tmp_path_factory.mktemp("case") / "case.duckdb"
    store = CaseStore(db)
    ingest_paths(store, [logs])
    report, alerts = run_detections(store, packaged_rules_dir())
    store.close()
    assert report.rule_errors == []
    return alerts


def _by(alerts: list[StoredAlert], analytic: str) -> list[StoredAlert]:
    return [alert for alert in alerts if alert.analytic_id == analytic]


def _values(alert: StoredAlert, kind: str) -> set[str]:
    return {entity.value for entity in alert.entities if entity.type == kind}


def test_legacy_global_admin_name(detected: list[StoredAlert]) -> None:
    found = _by(detected, "sigma:tw-entra-privileged-role")
    assert len(found) == 1
    assert _values(found[0], "user") >= {"attacker@example.com"}


def test_every_mailbox_permission(detected: list[StoredAlert]) -> None:
    found = _by(detected, "sigma:tw-mailbox-app-permission")
    assert len(found) == 1
    assert found[0].severity == "high"


def test_domain_added_and_federated(detected: list[StoredAlert]) -> None:
    assert [alert.severity for alert in _by(detected, "sigma:tw-domain-added")] == ["medium"]
    assert [alert.severity for alert in _by(detected, "sigma:tw-domain-federation")] == ["high"]


def test_owner_added_by_another_account(detected: list[StoredAlert]) -> None:
    found = _by(detected, "TW-OWNER-001")
    assert len(found) == 1
    assert _values(found[0], "user") >= {"attacker@example.com"}
    assert "helper@example.com" in found[0].description


def test_anchor_change_outside_sync(detected: list[StoredAlert]) -> None:
    found = _by(detected, "TW-ANCHOR-001")
    assert len(found) == 1
    assert _values(found[0], "user") >= {"attacker@example.com"}
    assert "ceo@example.com" in found[0].description


def test_mailbox_forwarding_on_not_off(detected: list[StoredAlert]) -> None:
    found = _by(detected, "sigma:tw-mailbox-forwarding")
    assert len(found) == 1
    assert _values(found[0], "user") >= {"attacker@example.com"}


def test_transport_rule_that_copies_mail(detected: list[StoredAlert]) -> None:
    found = _by(detected, "sigma:tw-transport-rule-forwarding")
    assert len(found) == 1
    assert _values(found[0], "user") >= {"attacker@example.com"}


def test_inbox_rules_split_by_forwarding(detected: list[StoredAlert]) -> None:
    forwarding = _by(detected, "sigma:tw-inbox-rule-forwarding")
    plain = _by(detected, "sigma:tw-inbox-rule")
    hiding = _by(detected, "sigma:tw-inbox-rule-hiding")
    assert len(forwarding) == 1 and _values(forwarding[0], "user") >= {"victim@example.com"}
    assert forwarding[0].severity == "high"
    users = set().union(*(_values(alert, "user") for alert in hiding))
    assert users >= {"bec@example.com", "bec2@example.com"}
    assert all(alert.severity == "medium" for alert in hiding)
    plain_users = set().union(*(_values(alert, "user") for alert in plain))
    assert plain_users >= {"staff@example.com", "staff2@example.com"}
    assert not plain_users & {"bec@example.com", "bec2@example.com", "victim@example.com", "staff3@example.com"}
    assert all(alert.severity == "low" for alert in plain)


def test_sentinel_office_activity_parameters_and_folder(tmp_path: Path) -> None:
    sentinel = tmp_path / "sentinel"
    sentinel.mkdir()
    rows = [
        {
            "TimeGenerated": "2026-12-08T09:00:00Z",
            "Operation": "New-InboxRule",
            "OfficeWorkload": "Exchange",
            "RecordType": "ExchangeAdmin",
            "UserId": "bec@example.com",
            "ClientIP": "203.0.113.16:50123",
            "ResultStatus": "Succeeded",
            "Parameters": json.dumps(
                [
                    {"Name": "SubjectOrBodyContainsWords", "Value": "invoice"},
                    {"Name": "MoveToFolder", "Value": "\\RSS Feeds"},
                ]
            ),
        },
        {
            "TimeGenerated": "2026-12-08T09:01:00Z",
            "Operation": "New-InboxRule",
            "OfficeWorkload": "Exchange",
            "RecordType": "ExchangeAdmin",
            "UserId": "staff@example.com",
            "ResultStatus": "Succeeded",
            "Parameters": json.dumps([{"Name": "MoveToFolder", "Value": "Customer X private folder"}]),
        },
    ]
    (sentinel / "OfficeActivity.jsonl").write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [sentinel])
    found = store.execute("SELECT user_name, target_resource FROM events ORDER BY event_time").fetchall()
    store.close()
    assert [row[1] for row in found] == [
        "MoveToFolder:RSS Feeds, SubjectOrBodyContainsWords, MoveToFolder",
        "MoveToFolder",
    ]
    # Folder names outside the hiding list are never stored.
    assert all("Customer" not in str(row[1]) for row in found)


def test_one_application_reading_many_mailboxes(detected: list[StoredAlert]) -> None:
    found = _by(detected, "TW-MAIL-001")
    assert len(found) == 1
    assert "app-sweep" in found[0].description
    assert "6 mailboxes" in found[0].description


def test_single_rc4_ticket(detected: list[StoredAlert]) -> None:
    found = _by(detected, "TW-KERB-002")
    assert len(found) == 1
    assert found[0].severity == "medium"
    assert _values(found[0], "user") == {"roaster"}
    assert "svc-sql" in found[0].description


def test_dcsync_in_text_but_not_between_domain_controllers(detected: list[StoredAlert]) -> None:
    found = _by(detected, "sigma:tw-dcsync")
    assert len(found) == 1
    assert _values(found[0], "user") >= {"operator"}


def test_amsi_tampering_in_a_script_block(detected: list[StoredAlert]) -> None:
    found = _by(detected, "sigma:tw-powershell-amsi")
    assert len(found) == 1
    assert _values(found[0], "host") == {"ws-attack"}


def test_splunk_text_time_zone_shifts_to_utc(tmp_path: Path) -> None:
    path = tmp_path / "windows-security.log"
    winter = datetime(2026, 12, 8, 9, 0, 0)
    summer = datetime(2026, 7, 8, 9, 0, 0)
    path.write_text(
        _text_event(winter, "4769", _ticket_body("alex", "svc-sql"))
        + _text_event(summer, "4769", _ticket_body("alex", "svc-sql")),
        encoding="utf-8",
    )
    zone = parse_zone("America/Chicago")
    times = [item[1]["TimeGenerated"] for item in iter_records(path, text_zone=zone) if not isinstance(item, ReadError)]
    # Six hours behind UTC in winter, five in daylight time.
    assert times == ["2026-12-08T15:00:00Z", "2026-07-08T14:00:00Z"]
    default = [item[1]["TimeGenerated"] for item in iter_records(path) if not isinstance(item, ReadError)]
    assert default == ["2026-12-08T09:00:00Z", "2026-07-08T09:00:00Z"]


def test_splunk_text_impossible_date_is_an_error(tmp_path: Path) -> None:
    path = tmp_path / "windows-security.log"
    text = _text_event(START, "4769", _ticket_body("alex", "svc-sql")).replace(START.strftime("%m/%d/%Y"), "02/30/2026")
    path.write_text(text, encoding="utf-8")
    records, errors = _read(path)
    assert records == []
    assert [error.error for error in errors] == ["winevent_text_time"]


def test_ingest_records_the_text_time_zone(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "windows-security.log").write_text(
        _text_event(datetime(2026, 12, 8, 9, 0, 0), "4769", _ticket_body("alex", "svc-sql")), encoding="utf-8"
    )
    store = CaseStore(tmp_path / "case.duckdb")
    report = ingest_paths(store, [logs], text_zone=parse_zone("America/Chicago"))
    row = store.execute("SELECT event_time FROM events").fetchone()
    stored = store.meta_get("ingest_report")
    store.close()
    assert report.text_time_zone == "America/Chicago"
    assert row is not None and row[0] == datetime(2026, 12, 8, 15, 0, 0)
    assert stored is not None and '"text_time_zone": "America/Chicago"' in stored


@pytest.mark.parametrize("name", ["", "Mars/Olympus", "../etc/passwd", "/etc/localtime", "America/" + "x" * 80, "a b"])
def test_unknown_time_zone_is_refused(name: str) -> None:
    with pytest.raises(ValueError, match="unknown time zone"):
        parse_zone(name)


def test_utc_time_zone_names() -> None:
    assert str(parse_zone("UTC")) == "UTC"
    assert str(parse_zone("utc")) == "UTC"
    assert str(parse_zone("Europe/London")) == "Europe/London"


def test_cli_text_time_zone(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "windows-security.log").write_text(
        _text_event(datetime(2026, 12, 8, 9, 0, 0), "4769", _ticket_body("alex", "svc-sql")), encoding="utf-8"
    )
    cases = str(tmp_path / "cases")
    args = ["ingest", "--case-dir", cases, "--case", "tz", "--input", str(logs)]
    assert cli_main([*args, "--text-time-zone", "Not/AZone"]) == 1
    assert "unknown time zone" in capsys.readouterr().err
    assert cli_main([*args, "--text-time-zone", "America/Chicago"]) == 0
    assert json.loads(capsys.readouterr().out)["text_time_zone"] == "America/Chicago"
