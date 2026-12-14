"""Linux syslog text files: /var/log/auth.log, /var/log/secure, /var/log/syslog,
/var/log/messages and journalctl's text output.

Each line is one message: a time, the host, the program (with its process id) and the
message. Three line heads are read:

- the classic form, "Dec 14 13:00:00 host sshd[812]: ...", whose time has no year and no
  zone;
- the ISO form that newer rsyslog setups write, "2026-12-14T13:00:00.123456-05:00 host
  sshd[812]: ...", and journalctl -o short-iso, whose offset has no colon;
- either one after a "<34>" priority, as a syslog receiver may keep it.

Messages from sshd, sudo, su, cron, the account tools and PAM are read for their user,
address, command and result, so the sign-in detections and Sigma's Linux rules work on
them. Every other message is kept as text for keyword rules.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any

from tracewright.ingest.fields import ip, text
from tracewright.jsonutil import dumps
from tracewright.models import Event

# The key a reader puts a parsed line under. It cannot be a field of a JSON record that
# Tracewright reads, so other sources never reach the syslog normalizer by accident.
SYSLOG_KEY = "\x00tracewright.syslog"

MAX_LINE_CHARS = 16_000
MESSAGE_CHARS = 8_000

_MONTHS = {name: index for index, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_PRIORITY = r"(?:<\d{1,3}>(?:1 )?)?"
_CLASSIC = re.compile(
    _PRIORITY + r"(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}(?P<day>\d{1,2})"
    r" (?P<clock>\d\d:\d\d:\d\d)(?:\.\d{1,9})? (?P<host>\S{1,255}) (?P<rest>.*)"
)
_ISO = re.compile(
    _PRIORITY + r"(?P<iso>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?)"
    r" (?P<host>\S{1,255}) (?P<rest>.*)"
)
# A program name, sometimes with a PAM module in parentheses as older systems wrote it
# ("sshd(pam_unix)"), then an optional process id.
_TAG = re.compile(r"(?P<program>[^\s\[\]:()]{1,64}(?:\([^\s()]{1,32}\))?)(?:\[(?P<pid>\d{1,10})\])?: ?(?P<message>.*)")
_REPEATED = re.compile(r"message repeated (?P<count>\d{1,9}) times: \[ ?(?P<inner>.*?) ?\]$")

# Programs whose messages go to auth.log (Debian) or secure (Red Hat).
_AUTH_PROGRAMS = frozenset(
    {
        "sshd",
        "sshd-session",
        "sudo",
        "su",
        "login",
        "passwd",
        "chpasswd",
        "chage",
        "chsh",
        "chfn",
        "useradd",
        "userdel",
        "usermod",
        "groupadd",
        "groupdel",
        "groupmod",
        "gpasswd",
        "newgrp",
        "systemd-logind",
        "polkitd",
        "pkexec",
        "unix_chkpwd",
        "gdm-password",
        "lightdm",
        "sddm",
        "xrdp-sesman",
    }
)
_SSHD = frozenset({"sshd", "sshd-session"})


def parse_line(line: str, zone: tzinfo, reference: datetime, *, tagged: bool = False) -> dict[str, Any] | None:
    """One syslog message, or None when the line is not one.

    zone is the zone of times that carry no offset. reference is when the file was last
    written, in UTC: a classic time has no year, so it takes the latest year that does
    not put it more than a day after the reference. A line with a time and host but no
    "program[pid]:" tag ("syslogd 1.4.1: restart.") is kept with no program, unless
    tagged asks for one.
    """
    line = line[:MAX_LINE_CHARS]
    head = _CLASSIC.match(line)
    when: datetime | None
    if head is not None:
        when = _classic_time(head, zone, reference)
    else:
        head = _ISO.match(line)
        if head is None:
            return None
        when = _iso_time(head.group("iso"), zone)
    if when is None:
        return None
    tag = _TAG.match(head.group("rest"))
    if tag is None:
        if tagged:
            return None
        return {
            "time": when,
            "host": head.group("host"),
            "program": "",
            "pid": None,
            "message": head.group("rest")[:MESSAGE_CHARS],
        }
    return {
        "time": when,
        "host": head.group("host"),
        "program": tag.group("program"),
        "pid": tag.group("pid"),
        "message": tag.group("message")[:MESSAGE_CHARS],
    }


def split_tag(text: str) -> tuple[str, str | None, str] | None:
    """The program, process id and message of a "program[pid]: message" text, for
    collectors that keep the tag inside the message."""
    tag = _TAG.match(text)
    if tag is None:
        return None
    return tag.group("program"), tag.group("pid"), tag.group("message")


def skippable(line: str) -> bool:
    """journalctl's own lines: "-- Boot 1a2b... --", "-- Logs begin at ... --" and
    "-- No entries --"."""
    return line.startswith("-- ")


def has_syslog_header(line: str) -> bool:
    """A line that starts with a syslog time and host, with or without a program tag."""
    return parse_line(line, UTC, datetime.now(UTC)) is not None


def is_syslog_line(line: str) -> bool:
    """A line that reads as syslog with a program tag, the test used to recognize a file."""
    return parse_line(line, UTC, datetime.now(UTC), tagged=True) is not None


def _classic_time(head: re.Match[str], zone: tzinfo, reference: datetime) -> datetime | None:
    month = _MONTHS[head.group("mon")]
    day = int(head.group("day"))
    hour, minute, second = (int(part) for part in head.group("clock").split(":"))
    limit = reference + timedelta(days=1)
    local_reference = reference.astimezone(zone)
    # February 29 needs the last leap year, up to eight years back across a century.
    for year in range(local_reference.year, local_reference.year - 9, -1):
        try:
            when = datetime(year, month, day, hour, minute, second, tzinfo=zone).astimezone(UTC)
        except ValueError:
            continue
        if when <= limit:
            return when
    return None


def _iso_time(value: str, zone: tzinfo) -> datetime | None:
    value = value.replace(" ", "T", 1)
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    elif len(value) > 5 and value[-5] in "+-" and value[-4:].isdigit() and value[-3] != ":":
        value = value[:-2] + ":" + value[-2:]
    # Python reads at most six digits of a fraction.
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=zone)
    return when.astimezone(UTC)


# What a recognized message says, in the event's terms.
class _Reading:
    def __init__(self) -> None:
        self.category = "host"
        self.kind = "info"
        self.code: str | None = None
        self.outcome = "unknown"
        self.user: str | None = None
        self.target: str | None = None
        self.address: str | None = None
        self.port: int | None = None
        self.command: str | None = None
        self.resource: str | None = None
        self.session: str | None = None
        self.extra: dict[str, str] = {}


_SSH_RESULT = re.compile(
    r"(?P<result>Accepted|Failed) (?P<method>\S{1,40}) for (?P<invalid>invalid user )?(?P<user>\S{0,256}?)"
    r" from (?P<address>\S{1,255}) port (?P<port>\d{1,5})"
)
_SSH_INVALID = re.compile(
    r"[Ii]nvalid user (?P<user>\S{0,256}?) from (?P<address>\S{1,255})(?: port (?P<port>\d{1,5}))?"
)
_PAM = re.compile(r"pam_unix\((?P<service>[^:)]{1,40})(?::(?P<stage>[^)]{1,20}))?\): (?P<what>.*)")
_PAM_SESSION = re.compile(
    r"session (?P<state>opened|closed) for user (?P<user>\S{1,256}?)(?:\(uid=\d+\))?"
    r"(?: by (?P<by>\S*?)(?:\(uid=\d+\))?)?$"
)
_PAIRS = re.compile(r"(\w{1,20})=(\S*)")
_SUDO = re.compile(
    r"^\s*(?P<user>\S{1,256}) : (?:(?P<reason>[^;]*?) ; )?TTY=(?P<tty>\S*) ; PWD=(?P<pwd>.*?) ;"
    r" USER=(?P<target>\S+) ;(?: GROUP=\S+ ;)?(?: TSID=\S+ ;)?(?: ENV=.*? ;)? COMMAND=(?P<command>.*)$"
)
_SU_DEBIAN = re.compile(r"(?P<failed>FAILED SU )?\(to (?P<target>\S{1,256})\) (?P<user>\S{1,256}) on (?P<tty>\S+)")
_SU_REDHAT = re.compile(r"(?P<result>FAILED SU|Successful su) for (?P<target>\S{1,256}) by (?P<user>\S{1,256})")
_NEW_USER = re.compile(r"new user: name=(?P<name>[^,]{1,256}), UID=(?P<uid>\d+), GID=(?P<gid>\d+)")
_NEW_GROUP = re.compile(r"new group: name=(?P<name>[^,]{1,256}), GID=(?P<gid>\d+)")
_DELETE_USER = re.compile(r"delete user '(?P<name>[^']{1,256})'")
_ADD_TO_GROUP = re.compile(r"add '(?P<name>[^']{1,256})' to (?:shadow )?group '(?P<group>[^']{1,256})'")
_PASSWORD_CHANGED = re.compile(r"password (?:changed|for '?(?P<other>[^' ]{1,256})'? changed) for (?P<name>\S{1,256})")
_LOGIND = re.compile(r"New session (?P<session>\S{1,64}) of user (?P<user>\S{1,256})\.")
_CRON_CMD = re.compile(r"\((?P<user>[^)]{1,256})\) CMD \((?P<command>.*)\)$")


def syslog_event(record: dict[str, Any]) -> Event | None:
    when = record.get("time")
    program = record.get("program")
    message = record.get("message")
    if not isinstance(when, datetime) or not isinstance(program, str) or not isinstance(message, str):
        return None
    base, module = _program(program)
    reading = _Reading()
    repeated = _REPEATED.match(message)
    body = message
    if repeated is not None:
        # rsyslog writes one line for a message repeated back to back; the count is kept,
        # but the line stays one event.
        body = repeated.group("inner")
        reading.extra["repeated"] = repeated.group("count")
    _read(base, module, body, reading)
    service = "auth" if base in _AUTH_PROGRAMS or module else "syslog"
    if program:
        reading.extra.setdefault("program", program[:80])
    pid = record.get("pid")
    if isinstance(pid, str) and pid:
        reading.extra["pid"] = pid
    for key in ("facility", "severity"):
        value = record.get(key)
        if isinstance(value, str) and value:
            reading.extra[key] = value[:40]
    return Event(
        event_time=when.astimezone(UTC).replace(tzinfo=None),
        event_category=reading.category,
        event_type=reading.kind,
        event_action=reading.code or base or None,
        event_outcome=reading.outcome,
        event_dataset=service,
        event_provider="syslog",
        log_product="linux",
        log_service=service,
        event_code=reading.code,
        message=message,
        user_name=text(reading.user, 256),
        target_user_name=text(reading.target, 256),
        target_resource=text(reading.resource, 256),
        source_ip=ip(reading.address),
        source_port=reading.port,
        host_name=text(record.get("host"), 255),
        session_id=reading.session,
        process_name=base or None,
        process_command_line=text(reading.command, 8000),
        extra=dumps(reading.extra),
    )


def _program(program: str) -> tuple[str, str | None]:
    """The program's own name (a path's last part) and the PAM module that older
    systems name beside it."""
    module = None
    if program.endswith(")") and "(" in program:
        program, module = program[:-1].split("(", 1)
    return program.rsplit("/", 1)[-1], module


def _read(base: str, module: str | None, message: str, reading: _Reading) -> None:
    lowered = base.lower()
    pam = _PAM.match(message)
    if module is not None or pam is not None:
        service = pam.group("service") if pam is not None else lowered
        what = pam.group("what") if pam is not None else message
        _read_pam(service, what, reading, counted=module is not None or service.split("-")[0] not in _SSHD)
        return
    if lowered in _SSHD:
        _read_sshd(message, reading)
    elif lowered == "sudo":
        _read_sudo(message, reading)
    elif lowered == "su":
        _read_su(message, reading)
    elif lowered in {"useradd", "userdel", "usermod", "groupadd", "gpasswd", "passwd", "chpasswd"}:
        _read_account(message, reading)
    elif lowered == "systemd-logind":
        found = _LOGIND.search(message)
        if found is not None:
            reading.category, reading.kind, reading.code = "session", "start", "session_started"
            reading.user, reading.session = found.group("user"), found.group("session")
    elif lowered in {"cron", "crond"}:
        found = _CRON_CMD.search(message)
        if found is not None:
            reading.category, reading.kind, reading.code = "process", "start", "cron_command"
            reading.user, reading.command = found.group("user"), found.group("command")


def _read_sshd(message: str, reading: _Reading) -> None:
    found = _SSH_RESULT.match(message)
    if found is not None:
        reading.category, reading.code = "authentication", "ssh_login"
        reading.kind = "start" if found.group("result") == "Accepted" else "info"
        reading.outcome = "success" if found.group("result") == "Accepted" else "failure"
        reading.user = found.group("user") or None
        reading.address, reading.port = found.group("address"), _port(found.group("port"))
        reading.extra["method"] = found.group("method")[:40]
        if found.group("invalid"):
            reading.extra["invalid_user"] = "true"
        return
    found = _SSH_INVALID.match(message)
    if found is not None:
        # sshd writes this before the attempt, then a Failed line for it, so it is kept
        # without a result: counting both would count each attempt twice.
        reading.category, reading.code = "authentication", "ssh_invalid_user"
        reading.user = found.group("user") or None
        reading.address, reading.port = found.group("address"), _port(found.group("port"))
        reading.extra["invalid_user"] = "true"


def _read_pam(service: str, what: str, reading: _Reading, counted: bool) -> None:
    reading.extra["pam_service"] = service[:40]
    if what.startswith("authentication failure"):
        pairs = dict(_PAIRS.findall(what))
        reading.category, reading.code = "authentication", "pam_auth_failure"
        # sshd also writes a Failed line for each of these; systems that log only through
        # PAM (older ones name the module beside the program) have only this one.
        reading.outcome = "failure" if counted else "unknown"
        reading.user = pairs.get("user") or pairs.get("ruser") or None
        reading.address = pairs.get("rhost") or None
        if not counted:
            reading.extra["also_logged_by"] = service[:40]
        return
    session = _PAM_SESSION.search(what)
    if session is not None:
        opened = session.group("state") == "opened"
        reading.category, reading.code = "session", "session_opened" if opened else "session_closed"
        reading.kind = "start" if opened else "end"
        by = session.group("by") or ""
        if by and not by.startswith("("):
            # su and sudo: the one who ran it acted, and the session is the target user's.
            reading.user, reading.target = by, session.group("user")
        else:
            reading.user = session.group("user")
        return
    # passwd and chpasswd report a changed password through PAM.
    _read_account(what, reading)


def _read_sudo(message: str, reading: _Reading) -> None:
    found = _SUDO.match(message)
    if found is None:
        return
    reading.category, reading.kind, reading.code = "process", "start", "sudo_command"
    reading.user, reading.target = found.group("user"), found.group("target")
    reading.command = found.group("command")
    reason = (found.group("reason") or "").strip()
    reading.outcome = "failure" if reason else "success"
    if reason:
        reading.extra["reason"] = reason[:200]
    reading.extra["tty"] = found.group("tty")[:40]


def _read_su(message: str, reading: _Reading) -> None:
    found = _SU_DEBIAN.match(message)
    if found is not None:
        failed = bool(found.group("failed"))
    else:
        found = _SU_REDHAT.match(message)
        if found is None:
            return
        failed = found.group("result") == "FAILED SU"
    reading.category, reading.kind, reading.code = "authentication", "start", "su"
    reading.outcome = "failure" if failed else "success"
    reading.user, reading.target = found.group("user"), found.group("target")


def _read_account(message: str, reading: _Reading) -> None:
    for pattern, code in (
        (_NEW_USER, "user_created"),
        (_NEW_GROUP, "group_created"),
        (_DELETE_USER, "user_deleted"),
        (_ADD_TO_GROUP, "group_member_added"),
        (_PASSWORD_CHANGED, "password_changed"),
    ):
        found = pattern.search(message)
        if found is None:
            continue
        reading.category, reading.kind, reading.code = "iam", "change", code
        reading.outcome = "success"
        names = found.groupdict()
        reading.target = names.get("name")
        if "group" in names:
            reading.resource = names["group"]
        elif code == "group_created":
            reading.resource, reading.target = names.get("name"), None
        for key in ("uid", "gid"):
            if names.get(key):
                reading.extra[key.upper()] = str(names[key])
        return


def _port(value: str | None) -> int | None:
    if not value:
        return None
    number = int(value)
    return number if 0 < number < 65536 else None
