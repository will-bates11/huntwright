"""Community Sigma rules for RPC Firewall, run on its own Windows event log as exported XML
and as Winlogbeat ships it. Every event here is invented."""

from __future__ import annotations

import json

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.run import ingest_paths
from tracewright.schema import positional_fields
from tracewright.store import CaseStore

DRSUAPI = "e3514235-4b06-11d1-ab04-00c04fc2dcd2"
EFSRPC = "df1941c5-fe89-4e79-bf10-463657acf44d"
LSARPC_EFS = "c681d488-d850-11d0-8c52-00c04fd90f7e"
SVCCTL = "367abb81-9844-35f1-ad32-98f038001003"


def _call(
    record: int, client: str, uuid: str, opnum: str, process_id: str = "712", principal: str = "CORP\\alex"
) -> list[str]:
    # The firewall's call event (3) writes these 15 values unnamed, in this order.
    return [
        "NdrServerCall2",
        process_id,
        "C:\\Windows\\System32\\lsass.exe",
        "ncacn_ip_tcp",
        "49667",
        client,
        uuid,
        opnum,
        principal,
        "6",
        "9",
        str(51000 + record),
        "192.0.2.20",
        "49667",
        "S-1-5-21-1-2-3-1104",
    ]


def _event(record: int, event_id: int, data: str) -> str:
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="RPCFW"/><EventID>{event_id}</EventID><Level>4</Level>'
        f'<TimeCreated SystemTime="2026-12-06T18:{40 + record:02d}:00.000000Z"/>'
        f"<EventRecordID>{record}</EventRecordID><Channel>RPCFW</Channel>"
        f"<Computer>dc01.corp.example</Computer></System><EventData>{data}</EventData></Event>"
    )


def _unnamed(values: list[str]) -> str:
    return "".join(f"<Data>{value}</Data>" if value else "<Data></Data>" for value in values)


def _named(values: list[str]) -> str:
    names = [
        "Function",
        "ProcessID",
        "ImagePath",
        "Protocol",
        "Endpoint",
        "ClientNetworkAddress",
        "InterfaceUuid",
        "OpNum",
        "ClientPrincipal",
    ]
    return "".join(f'<Data Name="{name}">{value}</Data>' for name, value in zip(names, values, strict=False))


def _xml() -> str:
    events = [
        # A DCSync call (DRSGetNCChanges is operation 3) from a workstation.
        _event(1, 3, _unnamed(_call(1, "203.0.113.70", DRSUAPI, "3"))),
        # Binding to the replication interface (operation 1) is routine and filtered out.
        _event(2, 3, _unnamed(_call(2, "203.0.113.71", DRSUAPI, "1"))),
        # Some exports name the values; those names are kept.
        _event(3, 3, _named(_call(3, "203.0.113.72", EFSRPC, "0"))),
        # An empty value keeps the ones after it in place.
        _event(4, 3, _unnamed(_call(4, "203.0.113.73", LSARPC_EFS, "4", process_id=""))),
        # Protection added (event 1) is not a call, so its values stay unnamed.
        _event(5, 1, _unnamed(["203.0.113.75", DRSUAPI, "3"])),
        # A truncated call and a client that is not an address are still read.
        _event(6, 3, _unnamed(["NdrServerCall2", "712", "x", "ncacn_ip_tcp", "49667", "not an address"])),
    ]
    return "<Events>" + "".join(events) + "</Events>\n"


def _winlogbeat() -> dict:
    params = _call(7, "203.0.113.74", SVCCTL, "12")
    return {
        "@timestamp": "2026-12-06T18:50:00.000Z",
        "event": {"code": "3", "dataset": "winlog.winlog", "kind": "event"},
        "host": {"name": "dc01.corp.example"},
        "winlog": {
            "channel": "RPCFW",
            "event_id": 3,
            "provider_name": "RPCFW",
            "event_data": {f"param{n}": value for n, value in enumerate(params, start=1)},
        },
    }


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("rpcfw")
    logs = root / "logs"
    logs.mkdir()
    (logs / "rpcfw.xml").write_text(_xml(), encoding="utf-8")
    (logs / "winlogbeat.ndjson").write_text(json.dumps(_winlogbeat()) + "\n", encoding="utf-8")
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs], workers=0)
    case.rebuild_deduped(force=True)
    return case


def _hosts(store: CaseStore, detection: dict[str, object]) -> list[str]:
    raw = {
        "title": "rpc firewall sample",
        "id": "tw-test-rpcfw",
        "level": "high",
        "logsource": {"category": "application", "product": "rpc_firewall"},
        "detection": detection,
    }
    rule = compile_rule(raw)
    rows = store.execute(
        f"SELECT source_ip FROM events_deduped WHERE {rule.where_sql} ORDER BY source_ip NULLS LAST", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def test_every_call_is_read(store: CaseStore) -> None:
    hosts = _hosts(store, {"selection": {"EventLog": "RPCFW", "EventID": 3}, "condition": "selection"})
    assert hosts == ["203.0.113.70", "203.0.113.71", "203.0.113.72", "203.0.113.73", "203.0.113.74", "None"]


def test_dcsync_rule_skips_routine_operations(store: CaseStore) -> None:
    detection = {
        "selection": {"EventLog": "RPCFW", "EventID": 3, "InterfaceUuid": DRSUAPI},
        "filter": {"OpNum": [0, 1, 12]},
        "condition": "selection and not filter",
    }
    assert _hosts(store, detection) == ["203.0.113.70"]


def test_named_values_and_alignment(store: CaseStore) -> None:
    detection = {
        "selection": {"EventLog": "RPCFW", "EventID": 3, "InterfaceUuid": [EFSRPC, LSARPC_EFS]},
        "condition": "selection",
    }
    assert _hosts(store, detection) == ["203.0.113.72", "203.0.113.73"]


def test_winlogbeat_parameters(store: CaseStore) -> None:
    detection = {"selection": {"EventID": 3, "InterfaceUuid": SVCCTL, "OpNum": 12}, "condition": "selection"}
    assert _hosts(store, detection) == ["203.0.113.74"]


def test_call_fields(store: CaseStore) -> None:
    row = store.execute(
        "SELECT event_action, event_category, user_name, destination_ip, source_port FROM events_deduped "
        "WHERE source_ip = '203.0.113.70'"
    ).fetchone()
    assert row == ("rpc call", "network", "alex", "192.0.2.20", 51001)


def test_other_events_keep_unnamed_values(store: CaseStore) -> None:
    rows = store.execute(
        "SELECT json_extract_string(extra, '$.InterfaceUuid') FROM events_deduped WHERE event_code = '1'"
    ).fetchall()
    assert rows == [(None,)]
    assert positional_fields("Microsoft-Windows-Security-Auditing", "3", ["a"]) == {}
    assert positional_fields(None, None, []) == {}
