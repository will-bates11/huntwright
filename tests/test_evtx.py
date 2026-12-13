"""Windows .evtx files, Kerberos TGT failures, and IPv4 addresses written in IPv6 form."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import shutil
import sys
from datetime import datetime
from pathlib import Path

import pytest

from tracewright.files import iter_log_files
from tracewright.ingest.read import ReadError, iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "evtx" / "Security_short_selected.evtx"
FIXTURE_SHA256 = "50c87926d2dfed9776906ffbcc77e61577940910a71fb1c1871860a4e2213456"

requires_evtx = pytest.mark.skipif(importlib.util.find_spec("evtx") is None, reason="evtx package not installed")


def test_fixture_is_the_documented_file() -> None:
    assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == FIXTURE_SHA256


@requires_evtx
def test_evtx_records_read_like_event_xml() -> None:
    items = list(iter_records(FIXTURE))
    assert not [item for item in items if isinstance(item, ReadError)]
    records = [item[1] for item in items if not isinstance(item, ReadError)]
    assert [record["EventID"] for record in records] == ["5152", "4611", "4776", "4625", "5152", "5157", "4673"]
    failed = next(record for record in records if record["EventID"] == "4625")
    assert failed["Channel"] == "Security"
    assert failed["Computer"] == "temporal"
    assert failed["TargetUserName"] == "Administrator"
    assert failed["IpAddress"] == "23.94.153.202"
    assert str(failed["TimeGenerated"]).startswith("2016-06-29T15:24:36")


@requires_evtx
def test_evtx_ingest_stores_windows_events(tmp_path: Path) -> None:
    logs = tmp_path / "logs"
    logs.mkdir()
    shutil.copy(FIXTURE, logs / "Security.evtx")
    files, skipped, _inventory = iter_log_files([logs])
    assert [path.name for path in files] == ["Security.evtx"]
    assert not skipped
    with CaseStore(tmp_path / "case.duckdb") as store:
        report = ingest_paths(store, [logs])
        assert report.stored == 7
        assert report.malformed == 0
        row = store.execute(
            "SELECT event_time, log_service, event_category, event_outcome, user_name, source_ip, host_name "
            "FROM events WHERE event_code = '4625'"
        ).fetchone()
    assert row == (
        datetime(2016, 6, 29, 15, 24, 36, 686000),
        "security",
        "authentication",
        "failure",
        "Administrator",
        "23.94.153.202",
        "temporal",
    )


@requires_evtx
def test_damaged_records_are_counted_and_the_file_still_finishes(tmp_path: Path) -> None:
    raw = bytearray(FIXTURE.read_bytes())
    # The first chunk starts at 4096 and its records after the 512 byte chunk header.
    raw[4096 + 600 : 4096 + 700] = b"A" * 100
    damaged = tmp_path / "damaged.evtx"
    damaged.write_bytes(bytes(raw))
    items = list(iter_records(damaged))
    errors = [item for item in items if isinstance(item, ReadError)]
    assert errors
    assert {item.error for item in errors} <= {"evtx_record", "xml", "xml_no_event_id"}


@requires_evtx
@pytest.mark.parametrize("content", [b"", b"not an event log" * 20, b"ElfFile\x00" + b"\x00" * 200])
def test_files_that_are_not_event_logs_give_one_error(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "bad.evtx"
    path.write_bytes(content)
    assert list(iter_records(path)) == [ReadError(1, "evtx")]


def test_missing_reader_package_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "Security.evtx"
    shutil.copy(FIXTURE, path)
    # None in sys.modules makes the import fail as if the package were not installed.
    monkeypatch.setitem(sys.modules, "evtx", None)
    assert list(iter_records(path)) == [ReadError(1, "evtx_reader_missing")]


def _kerberos_xml(code: str, when: str, account: str, address: str, status: str) -> str:
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{code}</EventID>"
        f"<TimeCreated SystemTime='{when}'/><EventRecordID>1</EventRecordID>"
        "<Channel>Security</Channel><Computer>dc01.example.test</Computer></System><EventData>"
        f"<Data Name='TargetUserName'>{account}</Data><Data Name='TargetDomainName'>EXAMPLE</Data>"
        "<Data Name='ServiceName'>krbtgt/EXAMPLE.TEST</Data>"
        f"<Data Name='IpAddress'>{address}</Data><Data Name='Status'>{status}</Data>"
        "</EventData></Event>"
    )


def test_kerberos_tgt_requests_are_sign_ins_with_ipv4_addresses(tmp_path: Path) -> None:
    events = [
        _kerberos_xml("4768", "2026-12-07T10:00:00.0000000Z", "nosuchuser", "::ffff:172.16.66.1", "0x6"),
        _kerberos_xml("4768", "2026-12-07T10:00:01.0000000Z", "pat", "::ffff:172.16.66.1", "0x0"),
        _kerberos_xml("4771", "2026-12-07T10:00:02.0000000Z", "pat", "::ffff:172.16.66.1", "0x18"),
    ]
    path = tmp_path / "security.xml"
    path.write_text("<Events>" + "".join(events) + "</Events>", encoding="utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [path])
        rows = store.execute(
            "SELECT event_code, event_category, event_outcome, user_name, source_ip FROM events ORDER BY event_time"
        ).fetchall()
    assert rows == [
        ("4768", "authentication", "failure", "nosuchuser", "172.16.66.1"),
        ("4768", "authentication", "success", "pat", "172.16.66.1"),
        ("4771", "authentication", "failure", "pat", "172.16.66.1"),
    ]


def test_ipv6_addresses_keep_their_form(tmp_path: Path) -> None:
    path = tmp_path / "security.xml"
    path.write_text(_kerberos_xml("4768", "2026-12-07T10:00:00.0000000Z", "pat", "2001:db8::7", "0x0"), "utf-8")
    with CaseStore(tmp_path / "case.duckdb") as store:
        ingest_paths(store, [path])
        row = store.execute("SELECT source_ip, extra FROM events").fetchone()
    assert row is not None
    assert row[0] == "2001:db8::7"
    assert json.loads(row[1])["Status"] == "0x0"
