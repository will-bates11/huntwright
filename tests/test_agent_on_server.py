"""Coding agents, MCP servers and agent settings on servers.

Each case has a look-alike from a developer's normal day that must stay quiet: an agent
started from a terminal or an editor with approvals off, an MCP server started by an
editor, and agent settings saved in a home folder. Every value is invented.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from tracewright.detect.run import StoredAlert, packaged_rules_dir, run_detections
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

DAY = datetime(2026, 12, 9, 0, 0, 0)


def _defender_process(when: datetime, host: str, program: str, command: str, parent: str, user: str) -> dict:
    return {
        "Timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
        "DeviceName": host,
        "ActionType": "ProcessCreated",
        "AccountName": user,
        "FileName": program,
        "ProcessCommandLine": command,
        "InitiatingProcessFileName": parent,
    }


def _defender_file(when: datetime, host: str, path: str, writer: str) -> dict:
    return {
        "Timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"),
        "DeviceName": host,
        "ActionType": "FileCreated",
        "FileName": path.rsplit("\\", 1)[-1],
        "FolderPath": path,
        "InitiatingProcessFileName": writer,
    }


def _elastic(when: datetime, host: str, user: str, *, process: dict, file: str | None = None) -> dict:
    record: dict = {
        "@timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "event": {
            "category": ["file" if file else "process"],
            "type": ["creation" if file else "start"],
            "dataset": "endpoint.events.file" if file else "endpoint.events.process",
        },
        "host": {"name": host},
        "user": {"name": user},
        "process": process,
    }
    if file:
        record["file"] = {"path": file}
    return record


@pytest.fixture(scope="module")
def detected(tmp_path_factory: pytest.TempPathFactory) -> list[StoredAlert]:
    logs = tmp_path_factory.mktemp("logs")
    at = DAY + timedelta(hours=10)
    defender = [
        # A developer runs an agent with approvals off from a terminal and from an editor.
        _defender_process(
            at, "dev-laptop", "claude.exe", "claude.exe --dangerously-skip-permissions", "WindowsTerminal.exe", "ana"
        ),
        _defender_process(at, "dev-laptop", "codex.exe", "codex.exe --full-auto", "Code.exe", "ana"),
        # An editor starts an MCP server.
        _defender_process(
            at,
            "dev-laptop",
            "node.exe",
            "node.exe C:\\Users\\ana\\AppData\\npm\\node_modules\\@modelcontextprotocol\\server-filesystem\\index.js",
            "Cursor.exe",
            "ana",
        ),
        # Settings saved in the developer's own profile.
        _defender_file(at, "dev-laptop", "C:\\Users\\ana\\.claude\\settings.json", "claude.exe"),
        # Attack: a web shell on IIS starts an agent, and the app pool writes agent settings.
        _defender_process(
            at + timedelta(minutes=5),
            "web01",
            "claude.exe",
            'claude.exe -p "find credentials" --dangerously-skip-permissions',
            "w3wp.exe",
            "IIS APPPOOL\\DefaultAppPool",
        ),
        _defender_file(at + timedelta(minutes=6), "web01", "C:\\inetpub\\wwwroot\\.mcp.json", "w3wp.exe"),
    ]
    elastic = [
        # A developer's shell on a Linux build box: approvals off, started by bash.
        _elastic(
            at,
            "build01",
            "ana",
            process={
                "name": "claude",
                "command_line": "claude --dangerously-skip-permissions",
                "parent": {"name": "bash"},
            },
        ),
        # Attack: a package install script runs agents with approvals off to search the host.
        _elastic(
            at + timedelta(minutes=1),
            "ci07",
            "runner",
            process={
                "name": "gemini",
                "command_line": "gemini --yolo -p 'list wallet files'",
                "parent": {"name": "node"},
            },
        ),
        # Attack: PHP starts the agent's node package and writes instructions into the web root.
        _elastic(
            at + timedelta(minutes=2),
            "app03",
            "www-data",
            process={
                "name": "node",
                "command_line": "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js -p x",
                "parent": {"name": "php-fpm"},
            },
        ),
        _elastic(
            at + timedelta(minutes=3),
            "app03",
            "www-data",
            process={"name": "php-fpm"},
            file="/var/www/app/CLAUDE.md",
        ),
    ]
    (logs / "DeviceEvents.json").write_text("".join(json.dumps(row) + "\n" for row in defender), encoding="utf-8")
    (logs / "logs-endpoint.events-default.ndjson").write_text(
        "".join(json.dumps(row) + "\n" for row in elastic), encoding="utf-8"
    )
    path = tmp_path_factory.mktemp("case") / "case.duckdb"
    with CaseStore(path) as store:
        ingest_paths(store, [logs])
        report, alerts = run_detections(store, packaged_rules_dir())
    assert report.rule_errors == []
    return [alert for alert in alerts if alert.analytic_id == "TW-AGENT-003"]


def _hosts(alerts: list[StoredAlert]) -> set[str]:
    return {entity.value.lower() for alert in alerts for entity in alert.entities if entity.type == "host"}


def test_agents_on_servers_are_found(detected: list[StoredAlert]) -> None:
    assert _hosts(detected) == {"web01", "ci07", "app03"}


def test_each_case_is_named(detected: list[StoredAlert]) -> None:
    text = " ".join(alert.description for alert in detected)
    assert "started by a web server or service account" in text
    assert "approvals off by node" in text
    assert "agent settings written to a server path" in text


def test_prompts_are_not_copied(detected: list[StoredAlert]) -> None:
    text = " ".join(alert.description for alert in detected)
    assert "credentials" not in text
    assert "wallet" not in text
