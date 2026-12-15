"""Synthetic regressions for defects found while evaluating a large export.

Every value in this module is invented. Nothing here is copied from a dataset.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta
from pathlib import Path

from tracewright.correlate import build_chains
from tracewright.detect.native import make_alert_id
from tracewright.detect.run import StoredAlert, _insert_alerts, packaged_rules_dir, run_detections
from tracewright.ingest.normalize import normalize
from tracewright.ingest.run import ingest_paths
from tracewright.models import Entity, Event
from tracewright.store import CaseStore


def _events(count: int):
    for index in range(count):
        yield Event(
            event_time=datetime(2026, 12, 6, 18, 0, 0),
            event_action=f"act{index % 50}",
            user_name=f"user{index % 200}",
            source_ip=f"198.51.100.{index % 250}",
            message=f"synthetic message {index}",
            event_provider="test",
        ).seal("synthetic.jsonl", index)


def test_bulk_insert_is_fast_and_idempotent(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    started = time.time()
    stored = store.insert_events(_events(6000))
    rate = 6000 / (time.time() - started)
    assert stored == 6000
    assert rate > 1000, rate
    again = store.insert_events(_events(6000))
    assert again == 0
    total = store.execute("SELECT count(*) FROM events").fetchone()
    assert total is not None and total[0] == 6000
    lone = Event(
        event_time=datetime(2026, 12, 6, 18, 1, 0),
        event_action="note",
        message="bad \ud800 tail",
        event_provider="test",
    ).seal("synthetic.jsonl", 99999)
    assert store.insert_events([lone]) == 1
    saved = store.execute("SELECT message FROM events WHERE event_action = 'note'").fetchone()
    assert saved is not None
    assert "\ud800" not in str(saved[0])
    store.close()


def test_elasticsearch_hit_envelope_is_unwrapped() -> None:
    hit = {
        "_index": ".ds-logs-iis.access-test-2026.12.06-000001",
        "_id": "abc123",
        "_source": {
            "@timestamp": "2026-12-06T18:46:01.000Z",
            "event": {"dataset": "iis.access", "category": ["web"], "kind": "event"},
            "source": {"ip": "203.0.113.9"},
            "url": {"path": "/login"},
            "http": {"request": {"method": "POST"}, "response": {"status_code": 200}},
            "host": {"name": "web01"},
        },
    }
    path = Path("logs-iis.access-test.ndjson.gz")
    flat = normalize(hit["_source"], path, 1)
    wrapped = normalize(hit, path, 1)
    assert flat is not None and wrapped is not None
    assert (wrapped.source_ip, wrapped.url_path) == ("203.0.113.9", "/login")
    literal = {"_source": {"note": "not a hit"}, "message": "keep me", "TimeGenerated": "2026-12-06T18:46:01Z"}
    kept = normalize(literal, Path("notes.jsonl"), 1)
    assert kept is not None
    assert kept.message == "keep me"


def test_same_second_requests_stay_in_the_richer_file(tmp_path: Path) -> None:
    primary = tmp_path / "primary"
    copy = tmp_path / "copy"
    primary.mkdir()
    copy.mkdir()

    def request(index: int, session: str | None = None) -> dict[str, object]:
        when = datetime(2026, 12, 6, 18, 0, 0) + timedelta(milliseconds=400 * index)
        record: dict[str, object] = {
            "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "event": {"dataset": "app.access", "action": "request", "category": ["web"]},
            "source": {"ip": "198.51.100.50"},
            "user": {"name": "ada"},
            "url": {"path": "/login"},
        }
        if session:
            record["session"] = {"id": session}
        return record

    lines = [json.dumps(request(index)) for index in range(30)]
    (primary / "access.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (copy / "access.ndjson").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (primary / "sessions.ndjson").write_text(
        json.dumps(request(0, "req-1")) + "\n" + json.dumps(request(0, "req-2")) + "\n",
        encoding="utf-8",
    )
    (copy / "sessions.ndjson").write_text(json.dumps(request(0, "req-1")) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [primary, copy])
    store.rebuild_deduped(force=True)
    raw = store.execute("SELECT count(*) FROM events").fetchone()
    deduped = store.execute("SELECT count(*) FROM events_deduped").fetchone()
    sessions = store.execute("SELECT count(*) FROM events_deduped WHERE session_id IN ('req-1', 'req-2')").fetchone()
    assert raw is not None and deduped is not None and sessions is not None
    assert raw[0] == 63
    assert deduped[0] == 32
    assert sessions[0] == 2
    store.rebuild_deduped(force=True)
    again = store.execute("SELECT count(*) FROM events_deduped").fetchone()
    assert again is not None and again[0] == 32
    store.close()


def test_distinct_script_blocks_are_not_collapsed(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()

    def script(when: str, text: str) -> dict[str, object]:
        return {
            "@timestamp": when,
            "event": {"code": "4104", "dataset": "windows.powershell_operational", "kind": "event"},
            "host": {"name": "hostA"},
            "powershell": {"file": {"script_block_text": text}},
        }

    rows = [
        script("2026-12-06T19:00:00.100Z", "Get-Date"),
        script("2026-12-06T19:00:00.700Z", "powershell -enc AAAA"),
    ]
    (logs / "logs-windows.powershell_operational-test.ndjson").write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )
    # The same script block exported a second time collapses.
    (logs / "logs-windows.powershell_operational-copy.ndjson").write_text(
        json.dumps(rows[0]) + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    store.rebuild_deduped(force=True)
    raw = store.execute("SELECT count(*) FROM events").fetchone()
    deduped = store.execute("SELECT count(*) FROM events_deduped").fetchone()
    assert raw is not None and deduped is not None
    assert raw[0] == 3
    assert deduped[0] == 2
    store.close()


def test_sigma_groups_are_split_when_the_gap_exceeds_fifteen_minutes(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()

    def encoded(when: str, host: str, text: str) -> dict[str, object]:
        return {
            "@timestamp": when,
            "event": {"code": "4104", "dataset": "windows.powershell_operational", "kind": "event"},
            "host": {"name": host},
            "powershell": {"file": {"script_block_text": text}},
        }

    rows = [
        encoded("2026-12-04T10:00:00Z", "hostA", "powershell -enc AAAA"),
        encoded("2026-12-04T14:00:01Z", "hostB", "powershell -enc BBBB"),
        encoded("2026-12-06T09:00:02Z", "hostA", "powershell -enc CCCC"),
    ]
    (logs / "logs-windows.powershell_operational-test.ndjson").write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    matched = [alert for alert in alerts if alert.analytic_id == "sigma:tw-powershell-encoded"]
    assert len(matched) == 3
    store.close()


def test_vendor_snapshots_of_one_incident_are_one_alert(tmp_path: Path) -> None:
    """Untitled medium imports roll up per dataset per day. A named rule stays its own alert.

    The earlier assertion expected the incident message as the title. Issue 11 changed that:
    a message without a rule name is not promoted to its own medium alert.
    """
    logs = tmp_path / "logs"
    logs.mkdir()

    def incident(when: str) -> dict[str, object]:
        return {
            "@timestamp": when,
            "event": {"kind": "alert", "dataset": "m365_defender.incident"},
            "message": "incident 42 updated",
        }

    named = {
        "@timestamp": "2026-12-06T19:30:00Z",
        "event": {"kind": "alert", "dataset": "m365_defender.incident", "severity": "high"},
        "kibana": {"alert": {"rule": {"name": "Suspicious inbox forwarding"}}},
        "message": "rule fired",
    }
    rows = [
        incident("2026-12-06T19:00:00Z"),
        incident("2026-12-06T19:00:05Z"),
        incident("2026-12-06T19:00:09Z"),
        named,
    ]
    (logs / "logs-m365_defender.incident-x.ndjson").write_text(
        "".join(json.dumps(row) + "\n" for row in rows),
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    vendor = [alert for alert in alerts if alert.analytic_id == "TW-VENDOR-001"]
    summary = [alert for alert in vendor if alert.severity == "info"]
    named_alerts = [alert for alert in vendor if alert.title == "Suspicious inbox forwarding"]
    assert len(summary) == 1
    assert summary[0].evidence_count == 3
    assert "incident 42" not in summary[0].title
    assert len(named_alerts) == 1
    store.close()


def test_chain_entity_uses_the_source_column_and_plain_pages_are_not_suspicious(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    web = {
        "@timestamp": "2026-12-06T19:00:00Z",
        "event": {"category": ["web"], "dataset": "test.web", "kind": "event"},
        "user": {"name": "svc_acct"},
        "url": {"path": "/Orders/List.aspx"},
        "source": {"ip": "198.51.100.7"},
        "http": {"request": {"method": "GET"}, "response": {"status_code": 200}},
    }
    role = {
        "@timestamp": "2026-12-06T19:10:00Z",
        "event": {
            "category": ["iam"],
            "dataset": "test.audit",
            "action": "Add member to role",
            "kind": "event",
        },
        "user": {"name": "svc_acct"},
        "group": {"name": "Global Administrator"},
    }
    (logs / "logs-test.web-x.ndjson").write_text(json.dumps(web) + "\n", encoding="utf-8")
    (logs / "logs-test.audit-x.ndjson").write_text(json.dumps(role) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    assert not any(alert.analytic_id == "sigma:tw-suspicious-web" for alert in alerts)
    store.close()

    shell = dict(web)
    shell["url"] = {"path": "/uploads/shell.aspx?cmd=whoami"}
    shell["@timestamp"] = "2026-12-06T19:05:00Z"
    (logs / "logs-test.web-x.ndjson").write_text(
        json.dumps(web) + "\n" + json.dumps(shell) + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case2.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    chains = [alert for alert in alerts if alert.analytic_id == "TW-CHAIN-001"]
    assert chains
    assert any(entity.type == "user" and entity.value == "svc_acct" for entity in chains[0].entities)
    assert not any(entity.type == "ip" and entity.value == "svc_acct" for entity in chains[0].entities)
    store.close()


def test_activity_identity_object_is_not_stored_as_the_user_name() -> None:
    record = {
        "time": "2026-12-06T19:43:33.0000000Z",
        "operationName": "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION",
        "category": "Administrative",
        "resultType": "Success",
        "callerIpAddress": "203.0.113.9",
        "identity": {
            "authorization": {
                "scope": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg1",
                "action": "Microsoft.Compute/virtualMachines/runCommand/action",
            },
            "claims": {"name": "Test User", "appid": "11111111-1111-1111-1111-111111111111"},
        },
        "resourceId": (
            "/SUBSCRIPTIONS/00000000-0000-0000-0000-000000000000/RESOURCEGROUPS/RG1/"
            "PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/VM1"
        ),
    }
    event = normalize(record, Path("PT1H.json"), 1)
    assert event is not None
    assert event.user_name == "Test User"
    assert event.source_ip == "203.0.113.9"
    listed = normalize(
        {"TimeGenerated": "2026-12-06T19:00:00Z", "OperationName": "Sign-in", "UserId": ["ada@example.com"]},
        Path("SigninLogs.jsonl"),
        1,
    )
    assert listed is not None
    assert listed.user_name == "ada@example.com"


def test_alert_ids_do_not_collide_inside_one_second(tmp_path: Path) -> None:
    first = datetime(2026, 12, 6, 19, 0, 0, 100000)
    second = datetime(2026, 12, 6, 19, 0, 0, 900000)

    def build(when: datetime, evidence: int) -> StoredAlert:
        return StoredAlert(
            make_alert_id("sigma:x", "user1", when),
            "sigma:x",
            "T",
            "high",
            when,
            when,
            "d",
            [],
            [],
            [],
            evidence,
            [],
            "native",
        )

    store = CaseStore(tmp_path / "case.duckdb")
    _insert_alerts(store, [build(first, 1), build(second, 2)])
    stored = store.execute("SELECT count(*) FROM alerts").fetchone()
    assert stored is not None and stored[0] == 2
    store.close()


def test_kubernetes_audit_and_graph_vendor_fields_map() -> None:
    k8s = {
        "@timestamp": "2026-12-06T20:00:00Z",
        "event": {"dataset": "k8s.audit"},
        "k8s": {
            "audit": {
                "verb": "get",
                "requestURI": "/api/v1/namespaces/demo/secrets/db",
                "objectRef": {"resource": "secrets", "name": "db", "namespace": "demo"},
                "user": {"username": "system:serviceaccount:demo:app"},
                "sourceIPs": ["198.51.100.20"],
                "responseStatus": {"code": 200},
            }
        },
    }
    event = normalize(k8s, Path("logs-k8s.audit-test.ndjson.gz"), 1)
    assert event is not None
    assert event.event_action == "get"
    assert event.user_name == "system:serviceaccount:demo:app"
    assert event.source_ip == "198.51.100.20"
    assert event.url_path == "/api/v1/namespaces/demo/secrets/db"
    assert event.target_resource == "demo/secrets/db"
    graph = {
        "@timestamp": "2026-12-06T20:00:00Z",
        "event": {"dataset": "azure.graphactivitylogs"},
        "azure": {
            "graphactivitylogs": {
                "ipaddress": "198.51.100.21",
                "request_method": "POST",
                "request_uri": "https://graph.example.test/v1.0/directoryRoles/role/members/$ref",
                "response_status_code": 204,
                "app_id": "11111111-1111-1111-1111-111111111111",
            }
        },
    }
    mapped = normalize(graph, Path("logs-azure.graphactivitylogs-test.ndjson.gz"), 1)
    assert mapped is not None
    assert mapped.http_method == "POST"
    assert mapped.source_ip == "198.51.100.21"
    assert mapped.url_path is not None and "directoryRoles" in mapped.url_path
    assert mapped.http_status == 204
    assert mapped.log_service == "graph"


def test_chain_span_does_not_glue_alerts_fourteen_hours_apart() -> None:
    start = datetime(2026, 12, 6, 10, 0, 0)

    def alert(index: int, minutes: int, entities: list[tuple[str, str]]) -> StoredAlert:
        when = start + timedelta(minutes=minutes)
        return StoredAlert(
            f"a{index}",
            "sigma:x",
            "T",
            "high",
            when,
            when,
            "d",
            [],
            [],
            [Entity(kind, value) for kind, value in entities],
            1,
            [],
            "native",
        )

    alerts = [
        alert(1, 0, [("ip", "198.51.100.1")]),
        alert(2, 420, [("ip", "198.51.100.1"), ("user", "u1")]),
        alert(3, 840, [("user", "u1")]),
    ]
    chains = build_chains(alerts)
    assert len(chains) == 1
    start = chains[0]["event_time"]
    end = chains[0]["end_time"]
    assert isinstance(start, datetime) and isinstance(end, datetime)
    assert end - start <= timedelta(hours=12)


def test_slow_spray_key_vault_and_storage_reads(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    rows = []
    start = datetime(2026, 12, 6, 19, 0, 0)
    for index in range(30):
        when = (start + timedelta(minutes=5 * index)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append(
            {
                "createdDateTime": when,
                "userPrincipalName": f"user{index % 4}@example.com",
                "ipAddress": "198.51.100.40",
                "status": {"errorCode": 50126},
            }
        )
    rows.append(
        {
            "TimeGenerated": "2026-12-06T19:20:00Z",
            "OperationName": "SecretList",
            "CallerIpAddress": "198.51.100.40",
            "ActivityStatusValue": "Success",
        }
    )
    rows.append(
        {
            "TimeGenerated": "2026-12-06T19:21:00Z",
            "OperationName": "SecretGet",
            "CallerIpAddress": "198.51.100.40",
            "ActivityStatusValue": "Success",
        }
    )
    for name in ("ListContainers", "ListBlobs", "GetBlob", "GetUserDelegationKey"):
        rows.append(
            {
                "TimeGenerated": "2026-12-06T19:30:00Z",
                "OperationName": name,
                "CallerIpAddress": "198.51.100.40",
                "ActivityStatusValue": "Success",
            }
        )
    (logs / "signIns-interactiveUser.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows if "createdDateTime" in row),
        encoding="utf-8",
    )
    # Put the sign-ins under a path the Entra classifier recognizes.
    entra = logs / "entra-lab"
    entra.mkdir()
    (logs / "signIns-interactiveUser.jsonl").replace(entra / "signIns-interactiveUser.jsonl")
    (logs / "AzureActivity.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows if "OperationName" in row),
        encoding="utf-8",
    )
    # Storage delegation also lives on the storage service so the Sigma rule can see it.
    (logs / "StorageBlobLogs.jsonl").write_text(
        json.dumps(
            {
                "TimeGenerated": "2026-12-06T19:30:00Z",
                "OperationName": "GetUserDelegationKey",
                "CallerIpAddress": "198.51.100.40",
                "ActivityStatusValue": "Success",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    ids = {alert.analytic_id for alert in alerts}
    assert "TW-SPRAY-003" in ids
    assert "TW-VAULT-001" in ids
    assert "TW-STORAGE-001" in ids
    assert "sigma:tw-storage-delegation-key" in ids
    store.close()


def test_message_trace_json_and_ual_tsv(tmp_path: Path) -> None:
    logs = tmp_path / "logs" / "m365-exchange"
    ual = tmp_path / "logs" / "m365-ual"
    logs.mkdir(parents=True)
    ual.mkdir()
    (logs / "message-trace.json").write_text(
        json.dumps(
            [
                {
                    "Received": "2026-12-06T19:00:00Z",
                    "SenderAddress": "sender@example.com",
                    "RecipientAddress": "recipient@example.com",
                    "FromIP": "203.0.113.10",
                    "Status": "Delivered",
                },
                {
                    "Received": "2026-12-06T19:05:00Z",
                    "SenderAddress": "other@example.com",
                    "RecipientAddress": "recipient@example.com",
                    "FromIP": "203.0.113.11",
                    "Status": "Failed",
                },
            ]
        ),
        encoding="utf-8",
    )
    header = "CreationDate\tUserId\tOperation\tClientIP\tWorkload\tRecordType\n"
    good = "2026-12-06T20:00:00Z\tada@example.com\tNew-InboxRule\t198.51.100.20\tExchange\t1\n"
    truncated = "2026-12-06T20:01:00Z\tpartial-only\n"
    (ual / "AuditLog.tsv").write_text(header + good + truncated, encoding="utf-8")
    (tmp_path / "logs" / "broken.json").write_text("this is not json\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    report = ingest_paths(store, [tmp_path / "logs"])
    rows = store.execute(
        """
        SELECT user_name, source_ip, event_action, event_time IS NOT NULL
        FROM events
        WHERE user_name IN ('sender@example.com', 'ada@example.com', 'other@example.com')
        """
    ).fetchall()
    by_user = {row[0]: row for row in rows}
    assert by_user["sender@example.com"] == ("sender@example.com", "203.0.113.10", "Delivered", True)
    assert by_user["other@example.com"][1] == "203.0.113.11"
    assert by_user["ada@example.com"] == ("ada@example.com", "198.51.100.20", "New-InboxRule", True)
    assert report.malformed >= 1
    empty = {item["path"]: item for item in report.empty_files}
    assert "broken.json" in empty
    assert empty["broken.json"]["reason"] == "malformed"
    stored_users = {row[0] for row in store.execute("SELECT user_name FROM events").fetchall()}
    assert "partial-only" not in stored_users
    store.close()


def test_service_principal_signin_after_web_request(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "app.ndjson").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "@timestamp": "2026-12-06T18:00:00Z",
                        "event": {"dataset": "app.access", "action": "request", "category": ["web"]},
                        "source": {"ip": "198.51.100.50"},
                        "url": {"path": "/health"},
                    }
                ),
                json.dumps(
                    {
                        "@timestamp": "2026-12-06T18:10:00Z",
                        "event": {"dataset": "app.access", "action": "request", "category": ["web"]},
                        "source": {"ip": "198.51.100.77"},
                        "url": {"path": "/health"},
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (logs / "AADServicePrincipalSignInLogs.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "TimeGenerated": "2026-12-06T19:40:00Z",
                        "ServicePrincipalName": "sync-app",
                        "IPAddress": "198.51.100.50",
                        "ResultType": 0,
                        "AppDisplayName": "sync-app",
                    }
                ),
                json.dumps(
                    {
                        "TimeGenerated": "2026-12-06T19:41:00Z",
                        "ServicePrincipalName": "sync-app",
                        "IPAddress": "198.51.100.50",
                        "ResultType": 0,
                    }
                ),
                json.dumps(
                    {
                        "TimeGenerated": "2026-12-06T19:42:00Z",
                        "ServicePrincipalName": "other-app",
                        "IPAddress": "198.51.100.99",
                        "ResultType": 0,
                    }
                ),
                json.dumps(
                    {
                        "TimeGenerated": "2026-12-07T06:00:00Z",
                        "ServicePrincipalName": "late-app",
                        "IPAddress": "198.51.100.77",
                        "ResultType": 0,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    hits = [alert for alert in alerts if alert.analytic_id == "TW-SPN-001"]
    assert len(hits) == 1
    assert hits[0].evidence_count == 2
    assert any(entity.value == "198.51.100.50" for entity in hits[0].entities)
    assert any(entity.value == "sync-app" for entity in hits[0].entities)
    store.close()


def test_credential_dump_and_certificate_issued_for_another_account(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()

    def script(when: str, text: str) -> dict[str, object]:
        return {
            "@timestamp": when,
            "event": {"code": "4104", "dataset": "windows.powershell_operational", "kind": "event"},
            "host": {"name": "hostA"},
            "powershell": {"file": {"script_block_text": text}},
        }

    (logs / "logs-windows.powershell_operational-tools.ndjson").write_text(
        json.dumps(script("2026-12-06T19:40:00Z", "rundll32 comsvcs.dll MiniDump"))
        + "\n"
        + json.dumps(script("2026-12-06T19:41:00Z", "Get-Date"))
        + "\n",
        encoding="utf-8",
    )
    (logs / "SecurityEvent.jsonl").write_text(
        json.dumps(
            {
                "TimeGenerated": "2026-12-06T20:31:00Z",
                "EventID": 4887,
                "SubjectUserName": "requester_one",
                "TargetUserName": "other_acct",
                "Computer": "ca01.example",
                "Activity": "A certificate was issued",
            }
        )
        + "\n"
        + json.dumps(
            {
                "TimeGenerated": "2026-12-06T20:32:00Z",
                "EventID": 4887,
                "SubjectUserName": "requester_one",
                "TargetUserName": "requester_one",
                "Computer": "ca01.example",
                "Activity": "A certificate was issued",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs])
    _report, alerts = run_detections(store, packaged_rules_dir())
    dump = [alert for alert in alerts if alert.analytic_id == "sigma:tw-credential-dump-module"]
    issued = [alert for alert in alerts if alert.analytic_id == "TW-ADCS-001"]
    assert len(dump) == 1
    assert len(issued) == 1
    assert any(entity.value == "other_acct" for entity in issued[0].entities)
    store.close()


def test_envelope_file_is_not_reported_as_empty(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    hit = {
        "_index": "logs-iis",
        "_id": "1",
        "_source": {
            "@timestamp": "2026-12-06T18:46:01Z",
            "event": {"dataset": "iis.access", "action": "request"},
            "source": {"ip": "203.0.113.9"},
        },
    }
    (logs / "logs-iis.access-test.ndjson").write_text(json.dumps(hit) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    report = ingest_paths(store, [logs])
    assert report.stored == 1
    assert report.empty_files == []
    store.close()


def test_same_second_calls_in_one_session_stay_distinct(tmp_path: Path) -> None:
    # An agent working through temporary keys often repeats a call within one second, for
    # example paging through a list. Each call must count, while a second export of the
    # same calls must not.
    primary = tmp_path / "primary"
    copy = tmp_path / "copy"
    primary.mkdir()
    copy.mkdir()
    start = datetime(2026, 12, 6, 18, 0, 0)
    calls = [
        {
            "eventVersion": "1.08",
            "userIdentity": {
                "type": "AssumedRole",
                "arn": "arn:aws:sts::111122223333:assumed-role/worker/w-1",
                "accountId": "111122223333",
                "accessKeyId": "ASIA" + "SAMESECONDEXAMP1",
            },
            "eventTime": (start + timedelta(milliseconds=200 * index)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "eventSource": "iam.amazonaws.com",
            "eventName": "ListUsers",
            "awsRegion": "us-east-1",
            "sourceIPAddress": "203.0.113.40",
            "eventType": "AwsApiCall",
        }
        for index in range(4)
    ]
    text = "".join(json.dumps(call) + "\n" for call in calls)
    (primary / "cloudtrail.json").write_text(text, encoding="utf-8")
    (copy / "cloudtrail.json").write_text(text, encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [primary])
    store.rebuild_deduped(force=True)
    one = store.execute("SELECT count(*), count(DISTINCT session_id) FROM events_deduped").fetchone()
    assert one is not None
    assert one[1] == 1
    assert one[0] == 4
    ingest_paths(store, [copy])
    store.rebuild_deduped(force=True)
    both = store.execute("SELECT count(*) FROM events").fetchone()
    deduped = store.execute("SELECT count(*) FROM events_deduped").fetchone()
    assert both is not None and deduped is not None
    assert both[0] == 8
    assert deduped[0] == 4
    store.close()


def test_cases_from_an_earlier_dedupe_rule_rebuild(tmp_path: Path) -> None:
    store = CaseStore(tmp_path / "case.duckdb")
    (tmp_path / "logs").mkdir()
    record = {"TimeGenerated": "2026-12-06T18:00:00Z", "OperationName": "ok", "Caller": "ada@example.com"}
    (tmp_path / "logs" / "AzureActivity.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    ingest_paths(store, [tmp_path / "logs"])
    store.rebuild_deduped(force=True)
    # A case saved by the earlier rule stamped only the row count, with a stale table.
    store.execute("DELETE FROM events_deduped")
    store.meta_set("dedupe_count", "1")
    store.rebuild_deduped()
    rows = store.execute("SELECT count(*) FROM events_deduped").fetchone()
    assert rows is not None and rows[0] == 1
    store.close()


def test_only_cloud_records_are_tagged_as_azure() -> None:
    # A Windows host's Security event may come from any machine, so it names no cloud.
    # A sign-in from Entra ID is an Azure record wherever the user sits.
    logon = {
        "TimeGenerated": "2026-12-06T18:46:01Z",
        "EventID": 4624,
        "Channel": "Security",
        "Computer": "ws1.corp.example",
        "TargetUserName": "ada",
        "IpAddress": "192.0.2.5",
    }
    sign_in = {
        "TimeGenerated": "2026-12-06T18:46:01Z",
        "UserPrincipalName": "ada@example.com",
        "IPAddress": "198.51.100.7",
        "ResultType": "0",
        "AppDisplayName": "Office 365",
    }
    host_event = normalize(logon, Path("SecurityEvent.jsonl"), 1)
    cloud_event = normalize(sign_in, Path("SigninLogs.jsonl"), 1)
    assert host_event is not None and cloud_event is not None
    assert (host_event.log_product, host_event.cloud_provider) == ("windows", None)
    assert (cloud_event.log_product, cloud_event.cloud_provider) == ("entra", "azure")
