"""Linux audit records, as auditd writes them to audit.log and as ausearch -i prints them.

Each line is one record: a type, the time and serial number of the audit event it belongs
to, and name=value pairs. Records are kept one by one, as Sigma's auditd rules read them,
with every field the line carries kept under its own name for those rules. The records of
one event (a SYSCALL with its EXECVE, CWD, PATH and PROCTITLE records) are read together,
so each one is stored with the event's user, session, program and result, which only the
SYSCALL record carries.

Three forms are read:

- raw, as audit.log holds it, where a value auditd had to encode (an argument with a
  space, a file name with an odd character, a process title) is written as hex;
- enriched (log_format = ENRICHED), raw with a group separator and upper-case names
  that resolve numbers to names, such as SYSCALL=execve and AUID="alice";
- interpreted, as ausearch -i prints it, with a local time and names in place of numbers.
"""

from __future__ import annotations

import re
from collections import OrderedDict
from datetime import UTC, datetime, tzinfo
from typing import Any

from tracewright.ingest.fields import ip, text
from tracewright.jsonutil import dumps
from tracewright.models import Event
from tracewright.redact import redact_arguments, redact_command_line
from tracewright.timeutil import parse_time

# The key a reader puts a parsed record under. It cannot be a field of a JSON record that
# Tracewright reads, so other sources never reach the audit normalizer by accident.
AUDITD_KEY = "\x00tracewright.auditd"

_HEAD = re.compile(
    r"(?:node=(?P<node>[^\s=]{1,255}) )?type=(?P<type>[A-Za-z0-9_]{1,64}) msg=audit\("
    r"(?:(?P<epoch>\d{1,12})(?:\.(?P<frac>\d{1,9}))?"
    r"|(?P<mon>\d{2})/(?P<day>\d{2})/(?P<year>\d{4}|\d{2}) (?P<hh>\d{2}):(?P<mm>\d{2}):(?P<ss>\d{2})"
    r"(?:\.(?P<ms>\d{1,9}))?)"
    # Some daemon records (DAEMON_CONFIG on older systems) put text after the header with
    # no colon: "msg=audit(...:34) config changed, auid=0 ...".
    r":(?P<serial>\d{1,20})\)(?:\s?:)?\s?"
)
_PAIR = re.compile(r"""([A-Za-z0-9_\-]{1,40}(?:\[\d{1,6}\])?)=("[^"]*"|'[^']*'|\S*)""")
# The kernel logs an argument too long for one record field in numbered pieces:
# a1_len=20000 a1[0]=... a1[1]=...
_PIECE = re.compile(r"(a\d{1,4})\[(\d{1,6})\]")
_HEX = re.compile(r"(?:[0-9A-F]{2})+")
_ARG = re.compile(r"a(\d{1,4})")
# Fields auditd hex-encodes when the value holds a space, a quote or a byte it cannot print,
# and otherwise quotes, so an unquoted value of one of them is always hex. Arguments of an
# EXECVE record (a0, a1, ...) are written the same way; in a SYSCALL record a0 to a3 are
# plain hex numbers and stay as written.
_ENCODED = frozenset({"proctitle", "name", "cwd", "comm", "exe", "cmd", "key"})
_UNSET = frozenset({"", "?", "unset", "4294967295", "-1", "(null)", "(none)"})
MAX_FIELDS = 300
MAX_VALUE_CHARS = 32_000
# Arguments joined into the command line. EXECVE can carry thousands; the command line
# keeps what fits in its limit anyway.
_MAX_ARGS = 2000


def is_audit_line(line: str) -> bool:
    return _HEAD.match(line) is not None


def skippable(line: str) -> bool:
    """Separator and header lines ausearch prints between events."""
    return not line or line.startswith(("----", "time->"))


def parse_line(line: str, zone: tzinfo = UTC) -> dict[str, Any] | None:
    """One audit record, or None when the line is not one. zone applies to ausearch -i times."""
    head = _HEAD.match(line)
    if head is None:
        return None
    interpreted = head.group("epoch") is None
    kind = head.group("type").upper()
    # ausearch -i has already decoded every value.
    decode: frozenset[str] = frozenset() if interpreted else _ENCODED
    args = not interpreted and kind == "EXECVE"
    when = _time(head, zone)
    if when is None:
        return None
    # ENRICHED logs put the resolved names after a group separator with no space.
    body = line[head.end() :].replace("\x1d", " ")
    fields: dict[str, str] = {}
    pieces: dict[str, list[tuple[int, str]]] = {}
    for match in _PAIR.finditer(body):
        if len(fields) >= MAX_FIELDS:
            break
        name, value = match.group(1), match.group(2)
        if value[:1] == "'" and name == "msg":
            # User-space records (USER_AUTH, SERVICE_STOP, ...) carry their own fields
            # inside msg='...'.
            for inner in _PAIR.finditer(value[1:-1]):
                if len(fields) >= MAX_FIELDS:
                    break
                fields.setdefault(inner.group(1), _value(inner.group(1), inner.group(2), decode, args))
            continue
        piece = _PIECE.fullmatch(name)
        if piece is not None:
            pieces.setdefault(piece.group(1), []).append((int(piece.group(2)), value))
            continue
        fields.setdefault(name, _value(name, value, decode, args))
    for name, parts in pieces.items():
        fields.setdefault(name, _joined(name, parts, decode, args))
    if interpreted and "SYSCALL" not in fields:
        # ausearch -i writes the syscall's name where audit.log has its number, which is
        # what the ENRICHED format adds as SYSCALL.
        name = fields.get("syscall", "")
        if name and not name.isdigit():
            fields["SYSCALL"] = name
    return {
        "type": kind,
        "time": when.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "serial": head.group("serial"),
        "node": head.group("node"),
        "interpreted": interpreted,
        "fields": fields,
    }


# auditd writes an event's records together, but records of events on other CPUs can come
# between them, and exports from a search tool may list them newest first. Records are
# held until this many other events have started, or the file ends. The caps bound memory
# for a file that never repeats an event.
_OPEN_EVENTS = 32
_EVENT_RECORDS = 128
# The SYSCALL record's fields that the event's other records lack and are stored with.
_SHARED = ("AUID", "auid", "UID", "uid", "ses", "exe", "comm", "success")


class EventJoiner:
    """Collects the records of each audit event, found by node, time and serial, and
    gives every record of the event the SYSCALL record's user, session, program and
    result under "context"."""

    def __init__(self) -> None:
        self._open: OrderedDict[tuple[object, object, object], list[tuple[int, dict[str, Any]]]] = OrderedDict()

    def add(self, number: int, record: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
        """Take one record. Returns the records of events that are complete, or as
        complete as the limits allow, each event's records in the order they were read."""
        key = (record.get("node"), record.get("time"), record.get("serial"))
        group = self._open.get(key)
        if group is None:
            group = []
            self._open[key] = group
        group.append((number, record))
        ready: list[tuple[int, dict[str, Any]]] = []
        if len(group) >= _EVENT_RECORDS:
            ready.extend(self._close(key))
        while len(self._open) > _OPEN_EVENTS:
            ready.extend(self._close(next(iter(self._open))))
        return ready

    def flush(self) -> list[tuple[int, dict[str, Any]]]:
        """The records still held, at the end of a file."""
        ready: list[tuple[int, dict[str, Any]]] = []
        while self._open:
            ready.extend(self._close(next(iter(self._open))))
        return ready

    def _close(self, key: tuple[object, object, object]) -> list[tuple[int, dict[str, Any]]]:
        group = self._open.pop(key)
        context: dict[str, str] = {}
        for _number, record in group:
            fields = record.get("fields")
            if record.get("type") == "SYSCALL" and isinstance(fields, dict):
                context = {name: str(fields[name]) for name in _SHARED if name in fields}
                break
        for _number, record in group:
            record["context"] = context
        return group


def _time(head: re.Match[str], zone: tzinfo) -> datetime | None:
    try:
        if head.group("epoch") is not None:
            fraction = (head.group("frac") or "0")[:6].ljust(6, "0")
            moment = datetime.fromtimestamp(int(head.group("epoch")), tz=UTC)
            return moment.replace(microsecond=int(fraction))
        year = int(head.group("year"))
        if year < 100:
            year += 2000
        fraction = (head.group("ms") or "0")[:6].ljust(6, "0")
        local = datetime(
            year,
            int(head.group("mon")),
            int(head.group("day")),
            int(head.group("hh")),
            int(head.group("mm")),
            int(head.group("ss")),
            int(fraction),
            tzinfo=zone,
        )
        return local.astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        return None


def _joined(name: str, parts: list[tuple[int, str]], decode: frozenset[str], args: bool) -> str:
    raws = [raw for _index, raw in sorted(parts)]
    if all(raw[:1] not in "\"'" for raw in raws):
        # Hex pieces are joined before decoding, so a character split across two pieces
        # decodes whole.
        return _value(name, "".join(raws), decode, args)
    return "".join(_value(name, raw, decode, args) for raw in raws)[:MAX_VALUE_CHARS]


def _value(name: str, raw: str, decode: frozenset[str], args: bool) -> str:
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1][:MAX_VALUE_CHARS]
    if (name in decode or (args and _ARG.fullmatch(name))) and _HEX.fullmatch(raw):
        decoded = bytes.fromhex(raw[: MAX_VALUE_CHARS * 2]).decode("utf-8", "replace")
        # A process title separates its arguments with NUL; a key list uses \x01.
        return re.sub(r"[\x00-\x1f\x7f]", " ", decoded).strip()
    return raw[:MAX_VALUE_CHARS]


# Record types by what they describe. A type not listed is kept as "other".
_CATEGORIES: dict[str, str] = {
    **dict.fromkeys(("EXECVE", "PROCTITLE", "SYSCALL", "USER_CMD", "BPRM_FCAPS", "OBJ_PID", "ANOM_ABEND"), "process"),
    **dict.fromkeys(("PATH", "CWD", "MMAP", "FD_PAIR"), "file"),
    **dict.fromkeys(("SOCKADDR", "SOCKETCALL", "NETFILTER_PKT"), "network"),
    **dict.fromkeys(
        (
            "USER_AUTH",
            "USER_ACCT",
            "USER_LOGIN",
            "USER_LOGOUT",
            "USER_START",
            "USER_END",
            "USER_ERR",
            "LOGIN",
            "CRED_ACQ",
            "CRED_DISP",
            "CRED_REFR",
            "ANOM_LOGIN_FAILURES",
        ),
        "authentication",
    ),
    **dict.fromkeys(
        (
            "ADD_USER",
            "DEL_USER",
            "USER_MGMT",
            "ADD_GROUP",
            "DEL_GROUP",
            "GRP_MGMT",
            "USER_CHAUTHTOK",
            "GRP_CHAUTHTOK",
            "CHUSER_ID",
            "CHGRP_ID",
            "ROLE_ASSIGN",
            "ROLE_REMOVE",
            "ROLE_MODIFY",
        ),
        "iam",
    ),
    **dict.fromkeys(
        (
            "CONFIG_CHANGE",
            "NETFILTER_CFG",
            "DAEMON_START",
            "DAEMON_END",
            "DAEMON_ABORT",
            "DAEMON_CONFIG",
            "DAEMON_ROTATE",
            "SERVICE_START",
            "SERVICE_STOP",
            "BPF",
            "KERN_MODULE",
            "SYSTEM_BOOT",
            "SYSTEM_SHUTDOWN",
            "SYSTEM_RUNLEVEL",
        ),
        "configuration",
    ),
}

# The fields Sigma's auditd rules check, first, so the per-record field limit never drops
# them: the record type, the syscall, the rule key, the program and the first arguments.
_FIRST = (
    "type",
    "SYSCALL",
    "syscall",
    "key",
    "success",
    "exe",
    "comm",
    *(f"a{index}" for index in range(10)),
    "argc",
    "name",
    "nametype",
    "cwd",
    "proctitle",
    "cmd",
    "unit",
    "op",
    "acct",
    "res",
    "exit",
    "AUID",
    "auid",
    "UID",
    "uid",
    "EUID",
    "euid",
    "pid",
    "ppid",
    "tty",
    "ses",
    "addr",
    "hostname",
    "terminal",
    "item",
    "mode",
)
_MESSAGE_CHARS = 4096
# How many of the record's fields extra keeps; the store keeps at most 40 per object.
_EXTRA_FIELDS = 39


def auditd_event(record: dict[str, Any]) -> Event | None:
    fields = record.get("fields")
    kind = record.get("type")
    if not isinstance(fields, dict) or not isinstance(kind, str):
        return None
    values: dict[str, str] = {str(key): str(value) for key, value in fields.items()}
    command: str | None = None
    process: str | None = None
    if kind == "EXECVE":
        args = _arguments(values)
        if args:
            command = " ".join(args)
            process = args[0]
            masked, _prints = redact_arguments(args)
            for index, value in enumerate(masked):
                values[f"a{index}"] = value
    elif kind == "PROCTITLE" and values.get("proctitle"):
        command = values["proctitle"]
    for name in ("proctitle", "cmd"):
        # These hold whole command lines, which the stored fields would otherwise keep
        # unmasked, since only the command line column gets the argument redaction.
        if values.get(name):
            values[name] = redact_command_line(values[name]).text
    if kind == "USER_CMD" and values.get("cmd"):
        command = command or fields.get("cmd")
    extra: dict[str, str] = {"type": kind}
    for name in _FIRST:
        if len(extra) >= _EXTRA_FIELDS:
            break
        if name != "type" and name in values:
            extra[name] = values[name]
    for name, value in values.items():
        if len(extra) >= _EXTRA_FIELDS:
            break
        extra.setdefault(name, value)
    extra["serial"] = str(record.get("serial") or "")
    raw_context = record.get("context")
    # The event's SYSCALL record, for the fields this record lacks. Its own values come
    # first, and extra keeps only the record's own fields, as the auditd rules expect.
    shared = {str(k): str(v) for k, v in raw_context.items()} if isinstance(raw_context, dict) else {}
    executable = _known(values.get("exe"))
    outcome = _outcome(values)
    if outcome == "unknown":
        outcome = _outcome(shared)
    account = _user(values) or _user(shared)
    user_id = _number(values, "auid") or _number(shared, "auid")
    if user_id is None and account is None:
        # A daemon has no login user; the uid it runs as names it. A record that names an
        # account (acct="jordan") keeps no uid, which is the uid of the program that logged
        # it, not the account's.
        user_id = _number(values, "uid") or _number(shared, "uid")
    # A raw log names users only by number. Alerts group and name events by user_name, so
    # the number stands in for a name there, written so it cannot be read as an account
    # called "1000".
    user_name = account or (f"uid {user_id}" if user_id else None)
    return Event(
        event_time=parse_time(record.get("time")),
        event_category=_CATEGORIES.get(kind, "other"),
        event_type="start" if kind in {"EXECVE", "USER_LOGIN", "USER_START"} else "info",
        event_action=kind.lower(),
        event_outcome=outcome,
        event_dataset="auditd",
        event_provider="auditd",
        log_product="linux",
        log_service="auditd",
        event_code=kind,
        message=_message(kind, values),
        user_name=user_name,
        user_id=user_id,
        source_ip=ip(_known(values.get("addr"))),
        # A user-space record's hostname names the remote client, not this host, so only
        # the node name (set when auditd is told to log it) names the host.
        host_name=text(record.get("node"), 200),
        session_id=_known(values.get("ses")) or _known(shared.get("ses")),
        process_name=executable
        or process
        or _known(values.get("comm"))
        or _known(shared.get("exe"))
        or _known(shared.get("comm")),
        process_command_line=command,
        file_path=text(_known(values.get("name")), 2000) if kind == "PATH" else None,
        extra=dumps(extra),
    )


def _arguments(values: dict[str, str]) -> list[str]:
    args: list[str] = []
    for index in range(_MAX_ARGS):
        value = values.get(f"a{index}")
        if value is None:
            break
        args.append(value)
    return args


def _known(value: str | None) -> str | None:
    if value is None or value.strip() in _UNSET:
        return None
    return value.strip()


def _user(values: dict[str, str]) -> str | None:
    # AUID is the login user, kept across sudo and su, so it names who acted. Interpreted
    # records hold names in the lower-case fields; numbers are left to user_id.
    for name in ("AUID", "auid", "acct", "UID", "uid"):
        value = _known(values.get(name))
        if value and not value.isdigit():
            return value
    return None


def _number(values: dict[str, str], name: str) -> str | None:
    value = _known(values.get(name))
    return value if value and value.isdigit() else None


def _outcome(values: dict[str, str]) -> str:
    success = (values.get("success") or "").lower()
    if success in {"yes", "no"}:
        return "success" if success == "yes" else "failure"
    result = (values.get("res") or values.get("result") or "").lower()
    if result in {"success", "1"}:
        return "success"
    if result in {"failed", "failure", "0"}:
        return "failure"
    return "unknown"


def _message(kind: str, values: dict[str, str]) -> str:
    """The record as one line of name=value pairs, for keyword searches."""
    parts = [f"type={kind}"]
    size = 0
    for name, value in values.items():
        part = f"{name}={value}" if " " not in value else f'{name}="{value}"'
        parts.append(part)
        size += len(part) + 1
        # The stored message is cut much shorter; this only bounds the work of masking it.
        if size > _MESSAGE_CHARS:
            break
    return " ".join(parts)[:_MESSAGE_CHARS]
