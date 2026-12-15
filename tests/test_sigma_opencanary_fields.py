"""Community Sigma rules for OpenCanary, run on the honeypot's own JSON log and on Elastic's
OpenCanary integration. Every event here is invented."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

T0 = datetime(2026, 12, 6, 18, 46, 0)
SECRET = "Synth" + "Value9x"


def _event(minute: int, logtype: int, source: str, port: int, **fields: object) -> dict:
    stamp = (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%d %H:%M:%S.%f")
    return {
        "dst_host": "192.0.2.10",
        "dst_port": port,
        "local_time": stamp,
        "local_time_adjusted": stamp,
        "logdata": fields.pop("logdata", {}),
        "logtype": logtype,
        "node_id": "canary-1",
        "src_host": source,
        "src_port": 51234,
        "utc_time": stamp,
        **fields,
    }


def _raw() -> list[dict]:
    return [
        # Attackers type passwords into the honeypot, and they are never kept.
        _event(
            0,
            4002,
            "203.0.113.61",
            22,
            honeycred=False,
            logdata={"USERNAME": "root", "PASSWORD": SECRET, "REMOTEVERSION": "SSH-2.0-libssh2_1.11.0"},
        ),
        _event(1, 5001, "203.0.113.62", 445),
        _event(2, 3001, "203.0.113.63", 80, logdata={"USERNAME": "admin", "PASSWORD": SECRET, "PATH": "/index.html"}),
        _event(3, 17001, "203.0.113.64", 6379, logdata={"CMD": f"AUTH {SECRET}"}),
        # A log type OpenCanary may add later keeps its number.
        _event(4, 99001, "203.0.113.65", 9999),
        # Malformed fields are dropped one by one, and the event is still read.
        _event(5, 2000, "not an address", 70000, node_id="x" * 400, logdata="USERNAME"),
    ]


def _elastic() -> list[dict]:
    return [
        {
            "@timestamp": "2026-12-06T18:52:00.000Z",
            "data_stream": {"dataset": "opencanary.events", "namespace": "default", "type": "logs"},
            "event": {"dataset": "opencanary.events", "kind": "alert"},
            "opencanary": {"logtype": 14001, "node_id": "canary-2"},
            "source": {"ip": "203.0.113.66", "port": 50000},
            "destination": {"ip": "192.0.2.11", "port": 3389},
        }
    ]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("opencanary")
    logs = root / "logs"
    logs.mkdir()
    (logs / "opencanary.log").write_text("\n".join(json.dumps(item) for item in _raw()) + "\n", encoding="utf-8")
    (logs / "elastic-opencanary.ndjson").write_text(
        "\n".join(json.dumps(item) for item in _elastic()) + "\n", encoding="utf-8"
    )
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs])
    case.rebuild_deduped(force=True)
    return case


def _sources(store: CaseStore, detection: dict[str, object]) -> list[str]:
    raw = {
        "title": "opencanary sample",
        "id": "tw-test-opencanary",
        "level": "high",
        "logsource": {"category": "application", "product": "opencanary"},
        "detection": detection,
    }
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT source_ip FROM events_deduped WHERE {rule.where_sql} ORDER BY source_ip NULLS LAST", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def _select(selection: dict[str, object]) -> dict[str, object]:
    return {"selection": selection, "condition": "selection"}


def test_every_event_is_read(store: CaseStore) -> None:
    assert len(_sources(store, _select({"logtype": [4002, 5001, 3001, 17001, 99001, 2000, 14001]}))) == 7


def test_log_types_from_community_rules(store: CaseStore) -> None:
    assert _sources(store, _select({"logtype": 4002})) == ["203.0.113.61"]
    assert _sources(store, _select({"logtype": 5001})) == ["203.0.113.62"]
    assert _sources(store, _select({"logtype": 3001})) == ["203.0.113.63"]
    assert _sources(store, _select({"logtype": 17001})) == ["203.0.113.64"]
    assert _sources(store, _select({"logtype": 99001})) == ["203.0.113.65"]


def test_elastic_documents(store: CaseStore) -> None:
    assert _sources(store, _select({"logtype": 14001})) == ["203.0.113.66"]


def test_addresses_and_node(store: CaseStore) -> None:
    assert _sources(store, _select({"dst_port": 6379, "node_id": "canary-1"})) == ["203.0.113.64"]
    row = store.execute("SELECT event_action, extra FROM events_deduped WHERE event_code = '4002'").fetchone()
    assert row == ("ssh login attempt", '{"username":"root","honeycred":false}')


def test_malformed_fields_are_dropped(store: CaseStore) -> None:
    row = store.execute(
        "SELECT source_ip, destination_port, host_name, extra FROM events_deduped WHERE event_code = '2000'"
    ).fetchone()
    assert row == (None, None, None, "{}")


def test_passwords_and_commands_are_not_stored(store: CaseStore) -> None:
    rows = store.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events_deduped").fetchall()
    assert rows
    assert not any(SECRET in str(value) for row in rows for value in row)
