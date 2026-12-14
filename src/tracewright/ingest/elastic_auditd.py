"""Linux audit events as Elastic stores them, turned back into audit records.

Two Elastic collectors ship Linux audit data, and neither keeps the record fields under
the names Sigma's auditd rules check (type, a0, exe, name, ...):

- Filebeat's auditd module and Elastic Agent's auditd integration (dataset auditd.log)
  keep one document per record, with most fields under auditd.log and some moved to ECS
  fields: exe to process.executable, the arguments to process.args, auid to
  user.audit.id.
- Auditbeat and Elastic Agent's auditd_manager integration keep one document per audit
  event, with the main record's fields under auditd.data, the command's arguments in
  process.args and the event's PATH records in auditd.paths.

A document that still holds the original lines (auditd.messages, or event.original) is
read from those, as the audit log itself would be. Otherwise the records are rebuilt from
the fields: one per document for Filebeat, and for Auditbeat the main record, an EXECVE
record for a command with its arguments, and a PATH record for each path. Auditbeat keeps
the rule key in the document's tags, and it goes back on the main record as key.
"""

from __future__ import annotations

from datetime import UTC
from typing import Any

from tracewright.ingest.auditd import EventJoiner, parse_line

# Bounds on what one document may expand into, so a crafted document cannot make a run
# store or parse without limit.
_MAX_MESSAGES = 128
_MAX_PATHS = 64
_MAX_ARGS = 2000
_MAX_FIELDS = 300
_MAX_VALUE_CHARS = 32_000
_MAX_OBJECTS = 1000

# Fields the collectors move from the record to ECS, and the record field each came from.
_FROM_ECS = (
    ("exe", "process.executable"),
    ("comm", "process.name"),
    ("pid", "process.pid"),
    ("ppid", "process.parent.pid"),
    ("auid", "user.audit.id"),
    ("AUID", "user.audit.name"),
    ("exit", "process.exit_code"),
    ("addr", "source.address"),
    ("terminal", "user.terminal"),
)
# Auditbeat moves the audit rule key (key=...) out of the record into the document's
# tags, one tag per key. Collectors and shippers add tags of their own to the same list;
# these are theirs and never a rule key. Logstash's failure tags start with "_".
_COLLECTOR_TAGS = frozenset(
    {
        "auditd_manager-auditd",
        "preserve_original_event",
        "forwarded",
        "beats_input_codec_plain_applied",
        "beats_input_codec_json_applied",
        "beats_input_raw_event",
    }
)
_MAX_KEYS = 16
# For a user-space record (ADD_USER, USER_LOGIN, ...) both collectors put the login user
# in user.id, so the ids there name a SYSCALL record's own uid and gid only.
_FROM_ECS_SYSCALL = (
    ("uid", "user.id"),
    ("UID", "user.name"),
    ("gid", "user.group.id"),
    ("euid", "user.effective.id"),
    ("egid", "user.effective.group.id"),
)


def is_elastic_audit(record: dict[str, Any]) -> bool:
    """Whether a document carries Elastic's audit fields."""
    return bool(_leaves(record, "auditd.log") or _leaves(record, "auditd.data") or _get(record, "auditd.message_type"))


def audit_records(record: dict[str, Any]) -> list[dict[str, Any]]:
    """The audit records in one Elastic document, in the form parse_line gives, each with
    its event's context. Empty when the document holds none."""
    raw = _from_raw_lines(record)
    if raw:
        return raw
    if _leaves(record, "auditd.log"):
        rebuilt = _from_filebeat(record)
    else:
        rebuilt = _from_auditbeat(record)
    return _joined(rebuilt)


def _from_raw_lines(record: dict[str, Any]) -> list[dict[str, Any]]:
    messages = _get(record, "auditd.messages")
    lines: list[str] = []
    if isinstance(messages, list):
        lines = [line for line in messages[:_MAX_MESSAGES] if isinstance(line, str)]
    if not lines:
        original = _get(record, "event.original")
        if isinstance(original, str):
            lines = original.splitlines()[:_MAX_MESSAGES]
    parsed = [parse_line(line.strip(), UTC) for line in lines if line.strip()]
    records = [item for item in parsed if item is not None]
    if not records or len(records) != len(parsed):
        # Lines that are not all audit records are not what this document holds; the
        # fields are read instead.
        return []
    # A raw line names users by number; the collector looked up the login user's name.
    audit_id = _scalar(_get(record, "auditd.user.audit.id") or _get(record, "user.audit.id"))
    audit_name = _scalar(_get(record, "auditd.user.audit.name") or _get(record, "user.audit.name"))
    if audit_id and audit_name:
        for item in records:
            fields = item["fields"]
            if fields.get("auid") == audit_id:
                fields.setdefault("AUID", audit_name)
    return _joined(records)


def _joined(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    joiner = EventJoiner()
    out: list[dict[str, Any]] = []
    for index, item in enumerate(records):
        out.extend(entry for _n, entry in joiner.add(index, item))
    out.extend(entry for _n, entry in joiner.flush())
    return out


def _from_filebeat(record: dict[str, Any]) -> list[dict[str, Any]]:
    log = _leaves(record, "auditd.log")
    kind = _scalar(log.pop("record_type", None))
    serial = _scalar(log.pop("sequence", None))
    node = _scalar(log.pop("node", None))
    if not kind:
        return []
    kind = kind.upper()
    fields = _fields(log)
    _name_syscall(fields)
    _restore(fields, record, kind)
    if kind == "EXECVE" and "a0" not in fields:
        _put_args(fields, _get(record, "process.args"))
    elif kind == "PROCTITLE":
        _put(fields, "proctitle", _get(record, "process.title"))
    elif kind == "CWD":
        _put(fields, "cwd", _get(record, "process.working_directory"))
    elif kind == "PATH":
        _put(fields, "name", _get(record, "file.path"))
    built = _record(record, kind, serial, node, fields)
    return [built] if built is not None else []


def _from_auditbeat(record: dict[str, Any]) -> list[dict[str, Any]]:
    kind = _scalar(_get(record, "auditd.message_type"))
    if not kind:
        return []
    kind = kind.upper()
    serial = _scalar(_get(record, "auditd.sequence") or _get(record, "event.sequence"))
    fields = _fields(_leaves(record, "auditd.data"))
    _name_syscall(fields)
    _put(fields, "ses", _get(record, "auditd.session"))
    _put(fields, "auid", _get(record, "auditd.user.audit.id"))
    _put(fields, "AUID", _get(record, "auditd.user.audit.name"))
    _restore(fields, record, kind)
    _put(fields, "key", _rule_key(record))
    records: list[dict[str, Any]] = []
    main = _record(record, kind, serial, None, fields)
    if main is not None:
        records.append(main)
    # Auditbeat fills process.args only from an event's EXECVE record.
    args = _get_list(record, "process.args")
    if args:
        execve: dict[str, str] = {}
        _put_args(execve, args)
        built = _record(record, "EXECVE", serial, None, execve)
        if built is not None:
            records.append(built)
    paths = _get_list(record, "auditd.paths")
    for path in paths[:_MAX_PATHS]:
        if isinstance(path, dict):
            built = _record(record, "PATH", serial, None, _fields(_flatten(path)))
            if built is not None:
                records.append(built)
    return records


def _rule_key(record: dict[str, Any]) -> str | None:
    """The audit rule keys Auditbeat put in the document's tags, joined by spaces as a
    key list reads in audit.log, or None when there are none."""
    tags = record.get("tags")
    if isinstance(tags, str):
        tags = [tags]
    if not isinstance(tags, list):
        return None
    keys: list[str] = []
    for tag in tags[:_MAX_OBJECTS]:
        if not isinstance(tag, str) or not tag or tag.startswith("_") or tag in _COLLECTOR_TAGS:
            continue
        if tag not in keys:
            keys.append(tag)
        if len(keys) >= _MAX_KEYS:
            break
    return " ".join(keys) if keys else None


def _record(
    record: dict[str, Any], kind: str, serial: str | None, node: str | None, fields: dict[str, str]
) -> dict[str, Any] | None:
    when = _get(record, "@timestamp")
    if not isinstance(when, str) or not when:
        return None
    return {
        "type": kind[:40],
        "time": when,
        # Records with no serial still belong together, as one document holds one event.
        "serial": serial or "",
        "node": node,
        "interpreted": True,
        "fields": fields,
    }


def _name_syscall(fields: dict[str, str]) -> None:
    syscall = fields.get("syscall", "")
    if syscall and not syscall.isdigit():
        # The collectors name the syscall where audit.log writes its number, as ausearch -i
        # does; the name is what the ENRICHED format adds as SYSCALL.
        fields.setdefault("SYSCALL", syscall)


def _restore(fields: dict[str, str], record: dict[str, Any], kind: str) -> None:
    for name, dotted in _FROM_ECS:
        _put(fields, name, _get(record, dotted))
    if kind == "SYSCALL":
        for name, dotted in _FROM_ECS_SYSCALL:
            _put(fields, name, _get(record, dotted))
    if "success" in fields or "res" in fields:
        return
    result = (_scalar(_get(record, "auditd.result") or _get(record, "event.outcome")) or "").lower()
    if result in {"success", "fail", "failure"}:
        if kind == "SYSCALL":
            fields["success"] = "yes" if result == "success" else "no"
        else:
            fields["res"] = "success" if result == "success" else "failed"


def _put(fields: dict[str, str], name: str, value: object) -> None:
    text = _scalar(value)
    if text and name not in fields and len(fields) < _MAX_FIELDS:
        fields[name] = text


def _put_args(fields: dict[str, str], args: object) -> None:
    if not isinstance(args, list):
        return
    values = [_scalar(arg) or "" for arg in args[:_MAX_ARGS]]
    if not values:
        return
    fields.setdefault("argc", str(len(values)))
    for index, value in enumerate(values):
        fields.setdefault(f"a{index}", value)


def _fields(leaves: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for name, value in leaves.items():
        if len(fields) >= _MAX_FIELDS:
            break
        text = _scalar(value)
        if text is not None:
            fields[name] = text
    return fields


def _scalar(value: object) -> str | None:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int | float):
        return str(value)
    if isinstance(value, str):
        return value[:_MAX_VALUE_CHARS]
    return None


def _flatten(value: dict[str, Any]) -> dict[str, Any]:
    """A nested object's leaves by their own names, the first of a name kept."""
    out: dict[str, Any] = {}
    stack: list[dict[str, Any]] = [value]
    visited = 0
    while stack and len(out) < _MAX_FIELDS and visited < _MAX_OBJECTS:
        current = stack.pop(0)
        visited += 1
        for key, item in current.items():
            if isinstance(item, dict):
                stack.append(item)
            elif isinstance(key, str):
                out.setdefault(key.rsplit(".", 1)[-1], item)
    return out


def _leaves(record: dict[str, Any], prefix: str) -> dict[str, Any]:
    """The fields under prefix, whether stored nested or with dotted names."""
    out: dict[str, Any] = {}
    nested = _get_object(record, prefix)
    if nested is not None:
        out.update(_flatten(nested))
    head = prefix + "."
    for key, item in record.items():
        if isinstance(key, str) and key.startswith(head) and not isinstance(item, dict):
            out.setdefault(key[len(head) :].rsplit(".", 1)[-1], item)
    return out


def _get_object(record: dict[str, Any], dotted: str) -> dict[str, Any] | None:
    current: Any = record
    for part in dotted.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current if isinstance(current, dict) else None


def _get(record: dict[str, Any], dotted: str) -> Any:
    current: Any = record
    for part in dotted.split("."):
        if not isinstance(current, dict):
            current = None
            break
        current = current.get(part)
    if current is not None:
        return current
    return record.get(dotted)


def _get_list(record: dict[str, Any], dotted: str) -> list[Any]:
    value = _get(record, dotted)
    return value if isinstance(value, list) else []
