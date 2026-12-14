"""Linux audit records (audit.log, the ENRICHED format and ausearch -i) and the Sigma
auditd rules that read their fields.

Every record here is invented: hosts, users, paths and commands are made up, and
addresses are documentation ranges.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from tracewright.detect.run import _sigma_hits
from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.ingest import auditd
from tracewright.ingest.read import ReadError, iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.redact import redact_arguments
from tracewright.store import CaseStore

_PASSWORD = "Synth" + "Value9x"
_GS = "\x1d"


def _hex(value: str) -> str:
    return value.encode().hex().upper()


RAW = [
    # An argument with a space is hex-encoded; the password follows its flag as its own argument.
    f'type=EXECVE msg=audit(1796670000.101:501): argc=5 a0="mysql" a1="-u" a2="app" a3="-p" a4="{_PASSWORD}"',
    f'type=EXECVE msg=audit(1796670000.102:502): argc=3 a0="sh" a1="-c" a2={_hex("cp /bin/sh /tmp/crond")}',
    (
        "type=SYSCALL msg=audit(1796670000.103:503): arch=c000003e syscall=42 success=no exit=-111"
        ' a0=3 a1=7ffd0a2b a2=10 a3=0 items=0 ppid=900 pid=901 auid=1000 uid=1000 euid=1000 ses=4 comm="curl"'
        f' exe="/usr/bin/curl" key="net_out"{_GS}ARCH=x86_64 SYSCALL=connect AUID="alex" UID="alex" EUID="alex"'
    ),
    f"type=PATH msg=audit(1796670000.104:504): item=0 name={_hex('/etc/ld.so.preload')} nametype=CREATE mode=0100644",
    f"type=PROCTITLE msg=audit(1796670000.105:505): proctitle={_hex('sudo\x00cat\x00/etc/shadow')}",
    (
        "type=USER_AUTH msg=audit(1796670000.106:506): pid=1200 uid=0 auid=4294967295 ses=4294967295"
        ' msg=\'op=PAM:authentication grantors=? acct="jordan" exe="/usr/sbin/sshd" hostname=192.0.2.44'
        " addr=192.0.2.44 terminal=ssh res=failed'"
    ),
    'node=lnx-b type=SERVICE_STOP msg=audit(1796670000.107:507): pid=1 uid=0 msg=\'unit=auditd comm="systemd"'
    ' exe="/usr/lib/systemd/systemd" res=success\'',
    "this line is not an audit record",
    "",
]

# ausearch -i prints local times, names in place of numbers and decoded arguments.
INTERPRETED = [
    "----",
    "time->Mon Dec  7 13:00:00 2026",
    "type=EXECVE msg=audit(12/07/2026 13:00:00.200:601) : argc=3 a0=chattr a1=-i a2=/etc/resolv.conf",
    "type=SYSCALL msg=audit(12/07/26 13:00:00.201:602) : arch=x86_64 syscall=memfd_create success=yes exit=3"
    " a0=0x55c0 a1=0x1 items=0 ppid=40 pid=41 auid=morgan uid=root comm=loader exe=/tmp/loader",
]


@pytest.fixture(scope="module")
def case(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("auditd")
    logs = root / "logs"
    logs.mkdir()
    (logs / "audit.log").write_text("\n".join(RAW) + "\n", encoding="utf-8")
    (logs / "ausearch.log").write_text("\n".join(INTERPRETED) + "\n", encoding="utf-8")
    store = CaseStore(root / "case.duckdb")
    ingest_paths(store, [logs], workers=0, text_zone=ZoneInfo("America/Chicago"))
    store.rebuild_deduped(force=True)
    return store


def _row(store: CaseStore, serial: str, columns: str) -> tuple[Any, ...]:
    row = store.execute(
        f"SELECT {columns} FROM events WHERE json_extract_string(extra, '$.serial') = ?", [serial]
    ).fetchone()
    assert row is not None
    return tuple(row)


def _serials(store: CaseStore, logsource: dict[str, Any], detection: dict[str, Any]) -> list[str]:
    compiled = compile_rule({"title": "auditd", "logsource": logsource, "detection": detection})
    assert compiled.unknown_fields == []
    rows = store.execute(
        f"SELECT json_extract_string(extra, '$.serial') FROM events_deduped WHERE {compiled.where_sql}",
        compiled.params,
    ).fetchall()
    return sorted(str(row[0]) for row in rows)


def test_every_audit_record_is_stored_as_a_linux_audit_log(case: CaseStore) -> None:
    rows = case.execute("SELECT log_product, log_service, event_provider, count(*) FROM events GROUP BY ALL").fetchall()
    assert rows == [("linux", "auditd", "auditd", 9)]


def test_unreadable_line_is_counted_and_the_rest_is_read(tmp_path: Path) -> None:
    path = tmp_path / "audit.log"
    path.write_text("\n".join(RAW), encoding="utf-8")
    items = list(iter_records(path))
    assert [item for item in items if isinstance(item, ReadError)] == [ReadError(8, "auditd")]
    assert sum(1 for item in items if not isinstance(item, ReadError)) == 7


def test_plain_application_log_is_still_refused(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    path.write_text("2026-12-07 13:00:00 INFO started\ntype=EXECVE without a header\n", encoding="utf-8")
    assert list(iter_records(path)) == [ReadError(1, "unrecognized_format")]


def test_execve_keeps_its_arguments_and_masks_the_password(case: CaseStore) -> None:
    process, command, extra = _row(case, "501", "process_name, process_command_line, extra")
    fields = json.loads(extra)
    assert process == "mysql"
    assert fields["a0"] == "mysql" and fields["a3"] == "-p"
    assert _PASSWORD not in command and _PASSWORD not in extra
    assert fields["a4"].startswith("[REDACTED:password")
    assert command.startswith("mysql -u app -p [REDACTED:password")
    message = _row(case, "501", "message")[0]
    assert _PASSWORD not in message


def test_hex_encoded_argument_is_decoded(case: CaseStore) -> None:
    command, extra = _row(case, "502", "process_command_line, extra")
    assert command == "sh -c cp /bin/sh /tmp/crond"
    assert json.loads(extra)["a2"] == "cp /bin/sh /tmp/crond"


def test_syscall_record_keeps_numbers_and_takes_enriched_names(case: CaseStore) -> None:
    user, user_id, outcome, process, extra = _row(case, "503", "user_name, user_id, event_outcome, process_name, extra")
    fields = json.loads(extra)
    # a0 to a3 of a syscall are numbers; "10" is not hex text to decode.
    assert (fields["a0"], fields["a2"]) == ("3", "10")
    assert (fields["SYSCALL"], fields["syscall"], fields["key"]) == ("connect", "42", "net_out")
    assert (user, user_id, outcome, process) == ("alex", "1000", "failure", "/usr/bin/curl")


def test_path_and_process_title_are_decoded(case: CaseStore) -> None:
    assert _row(case, "504", "event_category, file_path") == ("file", "/etc/ld.so.preload")
    assert _row(case, "505", "process_command_line") == ("sudo cat /etc/shadow",)


def test_user_space_record_reads_the_fields_inside_its_message(case: CaseStore) -> None:
    row = _row(case, "506", "event_category, user_name, source_ip, event_outcome, session_id, user_id")
    # The login user is unset (4294967295), so the account the record names is the user.
    assert row == ("authentication", "jordan", "192.0.2.44", "failure", None, None)
    assert _row(case, "507", "host_name, event_category") == ("lnx-b", "configuration")


def test_ausearch_output_uses_the_given_zone_and_names_the_syscall(case: CaseStore) -> None:
    when, command = _row(case, "601", "event_time, process_command_line")
    assert when == datetime(2026, 12, 7, 19, 0, 0, 200000)
    assert command == "chattr -i /etc/resolv.conf"
    user, extra = _row(case, "602", "user_name, extra")
    fields = json.loads(extra)
    # Interpreted values are already decoded; 0x55c0 stays as written.
    assert (fields["SYSCALL"], fields["a0"], fields["exe"]) == ("memfd_create", "0x55c0", "/tmp/loader")
    assert user == "morgan"


@pytest.mark.parametrize(
    ("detection", "serials"),
    [
        ({"s": {"type": "execve", "a0": "chattr", "a1|contains": "-i"}}, ["601"]),
        ({"s": {"type": "EXECVE", "a0": "sh", "a2|endswith": "/crond"}}, ["502"]),
        ({"s": {"type": "SYSCALL", "SYSCALL": "connect", "key": "net_out"}}, ["503"]),
        ({"s": {"type": "PATH", "name": "/etc/ld.so.preload", "nametype": "CREATE"}}, ["504"]),
        ({"s": {"type": "SERVICE_STOP", "unit": "auditd"}}, ["507"]),
        ({"s": {"SYSCALL": "memfd_create", "exe|startswith": "/tmp/"}}, ["602"]),
        ({"s": {"type": "EXECVE", "a4|exists": True}}, ["501"]),
        # A keyword list searches the record's text.
        ({"k": ["ld.so.preload"]}, ["504"]),
    ],
)
def test_auditd_rule_reads_the_record_fields(case: CaseStore, detection: dict[str, Any], serials: list[str]) -> None:
    condition = next(iter(detection))
    logsource = {"product": "linux", "service": "auditd"}
    assert _serials(case, logsource, {**detection, "condition": condition}) == serials


def test_other_rules_do_not_read_audit_field_names() -> None:
    rule = {
        "title": "not auditd",
        "logsource": {"product": "linux", "category": "process_creation"},
        "detection": {"s": {"a0": "chattr"}, "condition": "s"},
    }
    with pytest.raises(RuleError, match="unknown field"):
        compile_rule(rule)


def test_audit_field_name_outside_the_audit_pattern_is_not_read_from_extra() -> None:
    rule = {
        "title": "odd field",
        "logsource": {"product": "linux", "service": "auditd"},
        "detection": {"s": {"a0": "x"}, "t": {"odd.name": "y"}, "condition": "s or t"},
    }
    compiled = compile_rule(rule)
    assert compiled.unknown_fields == ["odd.name"]
    assert "odd.name" not in compiled.where_sql


def test_long_execve_keeps_the_fields_rules_check() -> None:
    args = " ".join(f'a{index}="x{index}"' for index in range(60))
    line = f"type=EXECVE msg=audit(1796670000.300:700): argc=60 {args}"
    record = auditd.parse_line(line)
    assert record is not None
    event = auditd.auditd_event(record)
    assert event is not None
    sealed = event.seal("audit.log", 1)
    fields = json.loads(sealed.extra)
    assert len(fields) <= 40
    assert [fields[f"a{index}"] for index in range(10)] == [f"x{index}" for index in range(10)]
    assert fields["type"] == "EXECVE" and fields["serial"] == "700"


def test_argument_logged_in_pieces_is_joined() -> None:
    first, second = _hex("/tmp/" + "x" * 10), _hex("y" * 10 + "/run.sh")
    line = f'type=EXECVE msg=audit(1796670000.400:800): argc=2 a0="bash" a1_len=40 a1[0]={first} a1[1]={second}'
    record = auditd.parse_line(line)
    assert record is not None
    assert record["fields"]["a1"] == "/tmp/" + "x" * 10 + "y" * 10 + "/run.sh"
    event = auditd.auditd_event(record)
    assert event is not None and event.process_command_line == "bash /tmp/" + "x" * 10 + "y" * 10 + "/run.sh"


def test_bad_time_or_huge_number_is_not_a_record() -> None:
    assert auditd.parse_line("type=EXECVE msg=audit(13/45/2026 13:00:00.200:1) : a0=x") is None
    assert auditd.parse_line("type=EXECVE msg=audit(999999999999:1): a0=x") is None


def test_raw_time_is_utc() -> None:
    record = auditd.parse_line('type=EXECVE msg=audit(1796670000.5:1): a0="id"')
    assert record is not None
    assert record["time"] == datetime.fromtimestamp(1796670000.5, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.500Z")


def test_separate_arguments_are_masked_as_one_command() -> None:
    masked, _prints = redact_arguments(["net", "user", "svc", _PASSWORD, "/add"])
    assert masked[:3] == ["net", "user", "svc"] and masked[4] == "/add"
    assert _PASSWORD not in masked[3]
    assert redact_arguments(["ls", "-la"]) == (["ls", "-la"], ())


def test_evidence_for_records_of_one_event_is_the_first_line(tmp_path: Path) -> None:
    # Records of one audit event share a time to the millisecond; the alert's evidence is
    # the earliest line, whichever order the store returns them in.
    lines = [
        f'type=PATH msg=audit(1796670000.222:900): item={index} name="/etc/ld.so.preload" nametype=CREATE'
        for index in range(6)
    ]
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "audit.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
    store = CaseStore(tmp_path / "case.duckdb")
    ingest_paths(store, [logs], workers=0)
    store.rebuild_deduped(force=True)
    rule = compile_rule(
        {
            "title": "preload",
            "logsource": {"product": "linux", "service": "auditd"},
            "detection": {"s": {"type": "PATH", "name": "/etc/ld.so.preload"}, "condition": "s"},
        }
    )
    alerts = _sigma_hits(store, rule)
    assert len(alerts) == 1
    first = store.execute("SELECT event_id FROM events WHERE src_line = 1").fetchone()
    assert first is not None
    assert alerts[0].evidence_ids == [first[0]]
