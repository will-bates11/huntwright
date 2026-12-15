"""Community Sigma rules for GitHub, run on enterprise and organization audit log events
from audit log streaming, the REST API and Elastic's GitHub integration. Every event here
is invented."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0, tzinfo=UTC)
SECRET = "Synth" + "Value9x"


def _millis(minute: int) -> int:
    return int((T0 + timedelta(minutes=minute)).timestamp() * 1000)


def _event(minute: int, actor: str, action: str, **fields: object) -> dict:
    return {
        "@timestamp": _millis(minute),
        "_document_id": f"corp-doc-{minute:04d}",
        "action": action,
        "actor": actor,
        "actor_ip": "203.0.113.40",
        "actor_location": {"country_code": "US"},
        "created_at": _millis(minute),
        "business": "corp-example",
        "org": "corp-example",
        "user_agent": "Mozilla/5.0",
        **fields,
    }


def _streamed() -> list[dict]:
    return [
        _event(0, "alex", "repo.destroy", repo="corp-example/web", operation_type="remove", visibility="private"),
        _event(1, "blair", "org.disable_two_factor_requirement", operation_type="modify"),
        # A secret's name is kept nowhere, and neither is any token detail.
        _event(
            2,
            "casey",
            "repo.create_actions_secret",
            repo="corp-example/web",
            name=f"DEPLOY_{SECRET}",
            hashed_token=SECRET,
            token_scopes="repo,workflow",
        ),
        _event(3, "dee", "secret_scanning_push_protection.bypass", repo="corp-example/api"),
        _event(4, "erin", "repo.create", repo="corp-example/docs", operation_type="create"),
        _event(5, "finn", "org.add_member", user="new-hire"),
        # Malformed names are dropped one by one, and the event is still read.
        _event(6, "gale", "repo.archived", repo={"name": "web"}, org="x" * 400, actor_ip="not an address"),
    ]


def _elastic() -> list[dict]:
    return [
        {
            "@timestamp": "2026-12-06T18:53:00.000Z",
            "data_stream": {"dataset": "github.audit", "namespace": "default", "type": "logs"},
            "event": {"action": "repo.transfer_outgoing", "dataset": "github.audit", "kind": "event"},
            "github": {"category": "repo", "org": "corp-example", "repo": "corp-example/tools"},
            "user": {"name": "hale"},
            "source": {"ip": "203.0.113.41"},
        }
    ]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("github")
    logs = root / "logs"
    logs.mkdir()
    (logs / "github-audit-stream.json").write_text(
        "\n".join(json.dumps(item) for item in _streamed()) + "\n", encoding="utf-8"
    )
    (logs / "elastic-github.ndjson").write_text(
        "\n".join(json.dumps(item) for item in _elastic()) + "\n", encoding="utf-8"
    )
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _users(store: CaseStore, detection: dict[str, object]) -> list[str]:
    raw = {
        "title": "github sample",
        "id": "tw-test-github",
        "level": "high",
        "logsource": {"product": "github", "service": "audit"},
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
    everyone = _users(store, _select({"action|contains": "."}))
    assert everyone == ["alex", "blair", "casey", "dee", "erin", "finn", "gale", "hale"]


def test_action_lists_from_community_rules(store: CaseStore) -> None:
    deleted = ["codespaces.destroy", "environment.delete", "project.delete", "repo.destroy"]
    assert _users(store, _select({"action": deleted})) == ["alex"]
    assert _users(store, _select({"action": "org.disable_two_factor_requirement"})) == ["blair"]
    assert _users(store, _select({"action": ["org.create_actions_secret", "repo.create_actions_secret"]})) == ["casey"]
    assert _users(store, _select({"action|contains": "secret_scanning_push_protection.bypass"})) == ["dee"]
    assert _users(store, _select({"action": ["org.add_member", "org.invite_member"]})) == ["finn"]


def test_elastic_documents(store: CaseStore) -> None:
    transferred = ["migration.create", "org.transfer_outgoing", "org.transfer", "repo.transfer_outgoing"]
    assert _users(store, _select({"action": transferred})) == ["hale"]
    assert _users(store, _select({"repo": "corp-example/tools"})) == ["hale"]


def test_names_and_address(store: CaseStore) -> None:
    assert _users(store, _select({"repo": "corp-example/web"})) == ["alex", "casey"]
    assert _users(store, _select({"user": "new-hire"})) == ["finn"]
    assert _users(store, _select({"operation_type": "create", "actor_ip": "203.0.113.40"})) == ["erin"]


def test_malformed_fields_are_dropped(store: CaseStore) -> None:
    row = store.execute("SELECT source_ip, extra FROM events_deduped WHERE user_name = 'gale'").fetchone()
    assert row == (None, '{"business":"corp-example"}')


def test_tokens_and_secret_names_are_not_stored(store: CaseStore) -> None:
    rows = store.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events_deduped").fetchall()
    assert rows
    assert not any(SECRET in str(value) for row in rows for value in row)
