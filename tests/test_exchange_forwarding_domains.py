"""Exchange forwarding records keep the domains mail goes to, and never the addresses.

Every value in this module is invented.
"""

from __future__ import annotations

import json
from pathlib import Path

from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

LOCAL_PARTS = ("drop", "bob", "copy", "audit", "hidden", "admin")


def _ual(minute: int, operation: str, user: str, parameters: object) -> dict:
    return {
        "CreationTime": f"2026-12-06T18:{minute:02d}:00",
        "Id": f"aaaaaaaa-0000-4000-8000-{minute:012d}",
        "Operation": operation,
        "OrganizationId": "11111111-2222-4333-8444-555555555555",
        "RecordType": 1,
        "ResultStatus": "True",
        "UserType": 2,
        "Version": 1,
        "Workload": "Exchange",
        "ClientIP": "203.0.113.10",
        "UserId": user,
        "Parameters": parameters,
    }


def _resources(tmp_path: Path, rows: list[dict], name: str = "ual.jsonl") -> tuple[list[str], list[tuple]]:
    logs = tmp_path / "logs" / "m365-ual"
    logs.mkdir(parents=True)
    (logs / name).write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [tmp_path / "logs"], workers=0)
    found = [str(row[0]) for row in store.execute("SELECT target_resource FROM events ORDER BY event_time").fetchall()]
    everything = store.execute("SELECT * FROM events").fetchall()
    store.close()
    return found, everything


def test_inbox_rule_and_mailbox_forwarding_keep_domains(tmp_path: Path) -> None:
    found, everything = _resources(
        tmp_path,
        [
            _ual(
                0,
                "New-InboxRule",
                "alex@corp.example",
                [
                    {"Name": "Name", "Value": "Fwd"},
                    {"Name": "ForwardTo", "Value": 'drop@mailbox.example.org;"Bob" [SMTP:bob@corp.example]'},
                ],
            ),
            _ual(
                1,
                "Set-Mailbox",
                "blair@corp.example",
                [
                    {"Name": "Identity", "Value": "blair@corp.example"},
                    {"Name": "ForwardingSmtpAddress", "Value": "smtp:copy@Relay.Example.NET"},
                ],
            ),
            # Sentinel and some exports write the list as text, with quotes escaped inside.
            _ual(
                2,
                "New-TransportRule",
                "casey@corp.example",
                json.dumps(
                    [
                        {"Name": "Name", "Value": "Archive"},
                        {"Name": "BlindCopyTo", "Value": '"Audit Box" <audit@collector.example.com>'},
                        {"Name": "Priority", "Value": "0"},
                    ]
                ),
            ),
            # The same list written with single quotes.
            _ual(
                3,
                "Set-InboxRule",
                "dee@corp.example",
                "[{'Name': 'RedirectTo', 'Value': 'hidden@drop.example.org'}, {'Name': 'Name', 'Value': 'r'}]",
            ),
            # Internal recipients named by Exchange legacy names hold no domain.
            _ual(
                4,
                "New-InboxRule",
                "erin@corp.example",
                [{"Name": "ForwardTo", "Value": "/o=ExchangeLabs/ou=Exchange Administrative Group/cn=Recipients/cn=x"}],
            ),
            # Forwarding turned off names nothing.
            _ual(5, "Set-Mailbox", "finn@corp.example", [{"Name": "ForwardingSmtpAddress", "Value": ""}]),
        ],
    )
    assert found == [
        "ForwardTo:mailbox.example.org, ForwardTo:corp.example, Name, ForwardTo",
        "ForwardingSmtpAddress:relay.example.net, Identity, ForwardingSmtpAddress",
        "BlindCopyTo:collector.example.com, Name, BlindCopyTo, Priority",
        "RedirectTo:drop.example.org, RedirectTo, Name",
        "ForwardTo",
        "None",
    ]
    # No address, and no part of one before the @, is stored anywhere in the case.
    stored = json.dumps([list(map(str, row)) for row in everything])
    assert "@" not in stored.replace("alex@corp.example", "").replace("blair@corp.example", "").replace(
        "casey@corp.example", ""
    ).replace("dee@corp.example", "").replace("erin@corp.example", "").replace("finn@corp.example", "")
    for part in LOCAL_PARTS:
        assert f"{part}@" not in stored


def test_domains_are_capped_and_listed_first(tmp_path: Path) -> None:
    recipients = ";".join(f"r{index}@d{index}.example.org" for index in range(12))
    parameters = [{"Name": f"Condition{index}", "Value": "x" * 10} for index in range(30)]
    parameters.append({"Name": "ForwardTo", "Value": recipients})
    [found], _ = _resources(tmp_path, [_ual(0, "New-InboxRule", "alex@corp.example", parameters)])
    assert found.startswith(", ".join(f"ForwardTo:d{index}.example.org" for index in range(5)) + ", Condition0")
    assert "d5.example.org" not in found
    assert len(found) <= 300


def test_forwarding_alert_names_the_domain(tmp_path: Path) -> None:
    logs = tmp_path / "logs" / "m365-ual"
    logs.mkdir(parents=True)
    row = _ual(0, "New-InboxRule", "alex@corp.example", [{"Name": "ForwardTo", "Value": "drop@mailbox.example.org"}])
    (logs / "ual.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [tmp_path / "logs"], workers=0)
    _report, alerts = run_detections(store, packaged_rules_dir())
    store.close()
    [alert] = [alert for alert in alerts if alert.analytic_id == "sigma:tw-inbox-rule-forwarding"]
    assert any(entity.value.startswith("ForwardTo:mailbox.example.org") for entity in alert.entities)
