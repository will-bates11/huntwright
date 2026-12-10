import json
from datetime import datetime, timedelta
from pathlib import Path

from tracewright.detect.run import packaged_rules_dir, run_detections
from tracewright.evaluate import score_case
from tracewright.ingest.run import ingest_paths
from tracewright.report import build_report, render_markdown
from tracewright.store import CaseStore

SECRET = "SuperSecretValue123"
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"


def _iso(value: datetime) -> str:
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")


def test_synthetic_intrusion_chain(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    start = datetime(2026, 12, 6, 18, 46, 1)
    web = []
    for index in range(30):
        when = start + timedelta(milliseconds=400 * index)
        url = "/admin/login"
        agent = "Mozilla/5.0"
        if index == 3:
            url = "/admin/login?id=1' or '1'='1"
        if index == 4:
            url = "/admin/login/shell.aspx?cmd=whoami"
            agent = f"Mozilla {JWT}"
        web.append(
            {
                "TimeGenerated": _iso(when),
                "ClientIp": "203.0.113.50",
                "RequestUri": url,
                "HttpMethod": "POST",
                "HttpStatus": 401 if index != 4 else 200,
                "UserAgent": agent,
                "UserPrincipalName": "ada@example.com" if index >= 4 else None,
            }
        )
    _write_jsonl(logs / "AGWAccessLogs.jsonl", web)
    _write_jsonl(
        logs / "bad.jsonl",
        [{"TimeGenerated": _iso(start), "OperationName": "ok"}],
    )
    with (logs / "bad.jsonl").open("a", encoding="utf-8") as handle:
        handle.write("{this is not json\n")

    failures = []
    for index in range(20):
        when = datetime(2026, 12, 6, 19, 30, 0) + timedelta(seconds=8 * index)
        failures.append(
            {
                "createdDateTime": _iso(when),
                "userPrincipalName": f"user{index}@example.com",
                "ipAddress": "203.0.113.50",
                "status": {"errorCode": 50126},
                "appDisplayName": "Portal",
            }
        )
    failures.append(
        {
            "createdDateTime": _iso(datetime(2026, 12, 6, 19, 0, 0)),
            "userPrincipalName": "ada@example.com",
            "ipAddress": "203.0.113.50",
            "status": {"errorCode": 0},
            "appDisplayName": "Azure Portal",
        }
    )
    entra = logs / "entra-lab"
    entra.mkdir()
    _write_jsonl(entra / "signIns-interactiveUser.jsonl", failures)
    _write_jsonl(
        entra / "directoryAudits.jsonl",
        [
            {
                "activityDateTime": _iso(datetime(2026, 12, 6, 19, 5, 0)),
                "activityDisplayName": "Add member to role",
                "category": "RoleManagement",
                "result": "success",
                "initiatedBy": {"user": {"userPrincipalName": "ada@example.com", "ipAddress": "203.0.113.50"}},
                "targetResources": [
                    {"type": "User", "userPrincipalName": "helpdesk@example.com"},
                    {"type": "Role", "displayName": "Global Administrator"},
                ],
            }
        ],
    )
    _write_jsonl(
        logs / "MicrosoftGraphActivityLogs.jsonl",
        [
            {
                "TimeGenerated": _iso(datetime(2026, 12, 6, 19, 4, 30)),
                "RequestUri": "https://graph.microsoft.com/v1.0/directoryRoles/role/members/$ref",
                "RequestMethod": "POST",
                "ResponseStatusCode": 204,
                "UserId": "ada@example.com",
                "IPAddress": "203.0.113.50",
            }
        ],
    )
    _write_jsonl(
        logs / "AzureActivity.jsonl",
        [
            {
                "TimeGenerated": _iso(datetime(2026, 12, 6, 18, 55, 0)),
                "OperationName": "Microsoft.Compute/virtualMachines/runCommand/action",
                "ActivityStatusValue": "Success",
                "Caller": "ada@example.com",
                "CallerIpAddress": "203.0.113.50",
                "ResourceId": "/subscriptions/example/virtualMachines/dc01",
            }
        ],
    )
    _write_jsonl(
        logs / "k8s-audit.jsonl",
        [
            {
                "requestReceivedTimestamp": "ignored",
                "stageTimestamp": _iso(datetime(2026, 12, 6, 18, 50, 0)),
                "verb": "get",
                "user": {"username": "ada@example.com"},
                "sourceIPs": ["203.0.113.50"],
                "objectRef": {"resource": "secrets", "namespace": "payments", "name": "db"},
            }
        ],
    )
    # The k8s record above has no TimeGenerated. Repeat it in a shape the normalizer accepts.
    _write_jsonl(
        logs / "k8s-audit.jsonl",
        [
            {
                "TimeGenerated": _iso(datetime(2026, 12, 6, 18, 50, 0)),
                "verb": "get",
                "UserPrincipalName": "ada@example.com",
                "IPAddress": "203.0.113.50",
                "objectRef": {"resource": "secrets", "namespace": "payments", "name": "db"},
            }
        ],
    )
    _write_jsonl(
        logs / "PSTranscript_CL.jsonl",
        [
            {
                "TimeGenerated": _iso(datetime(2026, 12, 6, 18, 52, 0)),
                "Computer": "web01.example",
                "ScriptBlockText": f"powershell -enc AA==; net use \\\\fs\\share password={SECRET}",
            }
        ],
    )
    _write_jsonl(
        logs / "app.ndjson",
        [
            {
                "@timestamp": _iso(datetime(2026, 12, 6, 18, 46, 30)),
                "event": {"dataset": "app.access", "action": "request", "category": ["web"]},
                "source": {"ip": "203.0.113.50"},
                "url": {"path": "/health"},
                "user_agent": {"original": "healthcheck"},
            }
        ],
    )

    store = CaseStore(tmp_path / "cases" / "lab" / "case.duckdb")
    report = ingest_paths(store, [logs])
    assert report.malformed >= 1
    assert report.stored > 30
    leaked = store.execute(
        """
        SELECT count(*) FROM events
        WHERE coalesce(message, '') LIKE ?
           OR coalesce(process_command_line, '') LIKE ?
           OR coalesce(user_agent, '') LIKE ?
           OR coalesce(url_path, '') LIKE ?
           OR coalesce(extra, '') LIKE ?
        """,
        [f"%{SECRET}%", f"%{SECRET}%", f"%{JWT}%", f"%{JWT}%", f"%{SECRET}%"],
    ).fetchone()
    assert leaked is not None and leaked[0] == 0

    detection, alerts = run_detections(store, packaged_rules_dir())
    titles = sorted({alert.analytic_id + " " + alert.title for alert in alerts})
    assert detection.rule_errors == [], detection.rule_errors
    assert any(alert.analytic_id == "TW-CADENCE-001" for alert in alerts), titles
    assert any(alert.analytic_id == "TW-SPRAY-001" for alert in alerts), titles
    assert any(alert.analytic_id == "TW-FOOTHOLD-001" for alert in alerts), titles
    assert any("T1098.003" in alert.techniques for alert in alerts), titles
    chains = store.execute("SELECT title, tactics FROM chains").fetchall()
    assert chains, titles
    assert any("privilege-escalation" in (row[1] or "") for row in chains)

    body = build_report(store)
    markdown = render_markdown(body)
    assert SECRET not in markdown
    assert JWT not in json.dumps(body)

    labels = tmp_path / "labels.json"
    labels.write_text(
        json.dumps(
            {
                "schema": "tracewright.eval.v1",
                "exhaustive": False,
                "steps": [
                    {
                        "id": "role",
                        "technique": "T1098.003",
                        "tactic": "privilege-escalation",
                        "start": "2026-12-06T19:00:00Z",
                        "end": "2026-12-06T19:10:00Z",
                        "entities": [{"type": "user", "value": "ada@example.com"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    score = score_case(store, labels)
    assert score["technique_recall"] == 1
    store.close()
