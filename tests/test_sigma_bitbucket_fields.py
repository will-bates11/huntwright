"""Community Sigma rules for Bitbucket, run on Atlassian Data Center audit log events from
the audit log file and the audit REST API. Every event here is invented."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0, tzinfo=UTC)
SECRET = "Synth" + "Value9x"


def _event(minute: int, user: str, category: str, action: str, **fields: object) -> dict:
    return {
        "affectedObjects": fields.pop(
            "objects", [{"id": "1", "name": "WEB", "type": "PROJECT", "uri": "/projects/WEB"}]
        ),
        "auditType": {
            "action": action,
            "actionI18nKey": "audit.action",
            "area": "SECURITY",
            "category": category,
            "categoryI18nKey": "audit.category",
            "level": "BASE",
        },
        "author": {"id": "2", "name": user, "type": "user", "uri": f"/users/{user}"},
        "changedValues": [],
        "extraAttributes": [],
        "method": "Browser",
        "source": "203.0.113.50",
        "system": "https://git.corp.example",
        "timestamp": {"epochSecond": int((T0 + timedelta(minutes=minute)).timestamp()), "nano": 0},
        "version": "1.0",
        **fields,
    }


def _file_events() -> list[dict]:
    return [
        _event(0, "alex", "Data pipeline", "Full data export triggered"),
        _event(1, "blair", "Permissions", "Global permission granted"),
        # Changed values and extra attributes can carry settings, and are never kept.
        _event(
            2,
            "casey",
            "Projects",
            "Project secret scanning rule deleted",
            changedValues=[{"key": "pattern", "from": SECRET, "to": ""}],
            extraAttributes=[{"name": "token", "value": SECRET}],
        ),
        _event(3, "dee", "Authentication", "User login failed(SSH)", method="SSH"),
        _event(4, "erin", "Repositories", "Repository created"),
        # Malformed fields are dropped one by one, and the event is still read.
        _event(5, "finn", "Auditing", "Audit log configuration updated", source="not an address", objects="WEB"),
    ]


def _api_events() -> list[dict]:
    # The audit REST API writes the type as type and the time as text.
    event = _event(6, "gale", "Authentication", "User login failed")
    event["type"] = event.pop("auditType")
    event["timestamp"] = "2026-12-06T18:52:00Z"
    return [event]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("bitbucket")
    logs = root / "logs"
    logs.mkdir()
    (logs / "20261206-00000.audit.log").write_text(
        "\n".join(json.dumps(item) for item in _file_events()) + "\n", encoding="utf-8"
    )
    (logs / "audit-api.json").write_text("\n".join(json.dumps(item) for item in _api_events()) + "\n", encoding="utf-8")
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, detection: dict[str, object]) -> list[str]:
    raw = {
        "title": "bitbucket sample",
        "id": "tw-test-bitbucket",
        "level": "high",
        "logsource": {"product": "bitbucket", "service": "audit"},
        "detection": detection,
    }
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT user_name FROM events_deduped WHERE {rule.where_sql} ORDER BY user_name", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def _select(selection: dict[str, object]) -> dict[str, object]:
    return {"selection": selection, "condition": "selection"}


def test_every_event_is_read(store: CaseStore) -> None:
    everyone = _users(store, _select({"auditType.level": "BASE"}))
    assert everyone == ["alex", "blair", "casey", "dee", "erin", "finn", "gale"]


def test_category_and_action_from_community_rules(store: CaseStore) -> None:
    export = {"auditType.category": "Data pipeline", "auditType.action": "Full data export triggered"}
    assert _users(store, _select(export)) == ["alex"]
    granted = {
        "auditType.category": "Permissions",
        "auditType.action": ["Global permission removed", "Global permission granted"],
    }
    assert _users(store, _select(granted)) == ["blair"]
    deleted = {
        "auditType.category": ["Projects", "Repositories"],
        "auditType.action": ["Project secret scanning rule deleted", "Repository secret scanning rule deleted"],
    }
    assert _users(store, _select(deleted)) == ["casey"]
    ssh = {"auditType.category": "Authentication", "auditType.action": "User login failed(SSH)"}
    assert _users(store, _select(ssh)) == ["dee"]


def test_audit_api_events(store: CaseStore) -> None:
    failed = {"auditType.category": "Authentication", "auditType.action": "User login failed"}
    assert _users(store, _select(failed)) == ["gale"]


def test_author_source_and_method(store: CaseStore) -> None:
    assert _users(store, _select({"method": "SSH"})) == ["dee"]
    assert _users(store, _select({"author.name": "erin", "source": "203.0.113.50"})) == ["erin"]


def test_malformed_fields_are_dropped(store: CaseStore) -> None:
    row = store.execute("SELECT source_ip, target_resource FROM events_deduped WHERE user_name = 'finn'").fetchone()
    assert row == (None, None)


def test_changed_values_are_not_stored(store: CaseStore) -> None:
    rows = store.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events_deduped").fetchall()
    assert rows
    assert not any(SECRET in str(value) for row in rows for value in row)
