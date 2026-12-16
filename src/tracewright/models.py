"""Normalized event and alert records."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from tracewright.redact import clip, fingerprint, redact_command_line, redact_text, redact_url
from tracewright.schema import COLUMN_NAMES

# Windows accepts command lines up to 32767 characters, and PowerShell logs a script block
# of about that size in one event. Detections search the whole stored value, so a shorter
# limit would let padding push the telling part out of reach.
COMMAND_LINE_LIMIT = 32768

_LIMITS = {
    "message": 1200,
    "user_agent": 400,
    "process_command_line": COMMAND_LINE_LIMIT,
    "url_path": 1500,
    "file_path": 500,
    "event_action": 300,
    "target_resource": 300,
    "dns_question": 300,
    "user_name": 200,
    "user_email": 200,
    "target_user_name": 200,
    "host_name": 200,
    "rule_name": 200,
}


@dataclass
class Entity:
    type: str
    value: str

    def key(self) -> tuple[str, str]:
        return (self.type, self.value.strip().lower())


@dataclass
class Event:
    event_id: str = ""
    content_hash: str = ""
    event_time: datetime | None = None
    ingested_at: datetime | None = None
    event_kind: str = "event"
    event_category: str = "other"
    event_type: str = "info"
    event_action: str | None = None
    event_outcome: str = "unknown"
    event_dataset: str = ""
    event_provider: str = ""
    log_product: str = ""
    log_service: str = ""
    event_code: str | None = None
    message: str | None = None
    user_name: str | None = None
    user_id: str | None = None
    user_email: str | None = None
    target_user_name: str | None = None
    target_resource: str | None = None
    source_ip: str | None = None
    source_port: int | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    host_name: str | None = None
    host_id: str | None = None
    user_agent: str | None = None
    session_id: str | None = None
    token_hash: str | None = None
    service_name: str | None = None
    cloud_provider: str | None = None
    cloud_account_id: str | None = None
    cloud_region: str | None = None
    cloud_service: str | None = None
    url_path: str | None = None
    http_method: str | None = None
    http_status: int | None = None
    process_name: str | None = None
    process_command_line: str | None = None
    parent_process_name: str | None = None
    file_path: str | None = None
    dns_question: str | None = None
    rule_name: str | None = None
    mitre: str | None = None
    severity: str | None = None
    src_file: str = ""
    src_line: int = 0
    extra: str = "{}"
    fingerprints: list[str] = field(default_factory=list)

    def seal(self, src_file: str, src_line: int) -> Event:
        self.src_file = src_file
        self.src_line = src_line
        if self.ingested_at is None:
            self.ingested_at = datetime.now(UTC).replace(tzinfo=None)
        prints: list[str] = []
        self.url_path, url_prints = _redact_url_field(self.url_path)
        prints.extend(url_prints)
        for name in (
            "message",
            "user_agent",
            "process_command_line",
            "file_path",
            "event_action",
            "target_resource",
            "dns_question",
            "session_id",
        ):
            current = getattr(self, name)
            if not isinstance(current, str) or not current:
                continue
            # Messages often repeat the command line, so both get the command-line patterns
            # that catch passwords given as arguments.
            red = redact_command_line(current) if name in _COMMAND_FIELDS else redact_text(current)
            setattr(self, name, red.text)
            prints.extend(red.fingerprints)
        self.extra, extra_prints = _redact_extra(self.extra)
        prints.extend(extra_prints)
        for name, limit in _LIMITS.items():
            current = getattr(self, name)
            if isinstance(current, str):
                setattr(self, name, clip(current, limit))
        if prints and not self.token_hash:
            self.token_hash = prints[0]
        elif prints and self.token_hash and self.token_hash not in prints:
            # Keep an explicit session fingerprint when one was already chosen.
            pass
        self.fingerprints = list(dict.fromkeys(prints))
        self.content_hash = _content_hash(self)
        self.event_id = _event_id(self)
        return self

    def as_tuple(self) -> tuple[object, ...]:
        values: list[object] = []
        for name in COLUMN_NAMES:
            values.append(getattr(self, name))
        return tuple(values)


_COMMAND_FIELDS = {"process_command_line", "message"}
# One value in extra, and the whole JSON. PowerShell's ContextInfo names the script about
# 400 characters in, so a value keeps up to 1000. A record over the total loses whole
# fields, never a cut value.
EXTRA_VALUE_LIMIT = 1000
EXTRA_LIMIT = 8000
# Fields that hold command lines, and so get the command line redaction. A scheduled task's
# XML and a WMI consumer's Destination carry the commands they run, and a PowerShell module
# log's Payload carries the bound parameters of each command, passwords included.
_COMMAND_KEY = re.compile(r"(?i)command|cmdline|cmd_line|script|taskcontent|^destination$|^payload$")


def _redact_url_field(value: str | None) -> tuple[str | None, list[str]]:
    if not value:
        return value, []
    red = redact_url(value)
    return red.text, list(red.fingerprints)


def _redact_extra(raw: str) -> tuple[str, list[str]]:
    try:
        obj = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        red = redact_text(raw)
        clipped = clip(red.text, EXTRA_LIMIT) or ""
        return clipped, list(red.fingerprints)
    prints: list[str] = []

    def walk(value: object, command: bool = False) -> object:
        if isinstance(value, str):
            red = redact_command_line(value) if command else redact_text(value)
            prints.extend(red.fingerprints)
            return clip(red.text, EXTRA_VALUE_LIMIT)
        if isinstance(value, list):
            return [walk(item, command) for item in value[:20]]
        if isinstance(value, dict):
            return {
                str(key)[:80]: walk(item, command or bool(_COMMAND_KEY.search(str(key))))
                for key, item in list(value.items())[:40]
            }
        return value

    cleaned = walk(obj)
    encoded = json.dumps(cleaned, separators=(",", ":"), default=str)
    if isinstance(cleaned, dict):
        # Drop whole fields rather than cut the text, so the column stays valid JSON that
        # rules can read fields from.
        while len(encoded) > EXTRA_LIMIT and cleaned:
            cleaned.popitem()
            encoded = json.dumps(cleaned, separators=(",", ":"), default=str)
    return clip(encoded, EXTRA_LIMIT) or "{}", prints


def _content_hash(event: Event) -> str:
    """Identity for collapsing two exports of the same activity.

    Command lines, messages, process and file names, and DNS questions are part of the
    hash so two different endpoint events in the same second stay distinct. The source
    line is not part of the hash. Deduped retention of repeated requests is decided in
    the store, so two exports of one action can still collapse.
    """
    when = event.event_time.strftime("%Y-%m-%dT%H:%M:%S") if event.event_time else ""
    parts = [
        when,
        event.log_service or "",
        event.event_action or "",
        event.event_code or "",
        event.user_name or "",
        event.source_ip or "",
        event.host_name or "",
        event.url_path or "",
        event.event_outcome or "",
        event.http_method or "",
        event.message or "",
        event.process_name or "",
        event.process_command_line or "",
        event.file_path or "",
        event.destination_ip or "",
        str(event.destination_port or ""),
        event.rule_name or "",
        event.dns_question or "",
    ]
    return hashlib.sha256("\n".join(parts).encode("utf-8", "surrogatepass")).hexdigest()


def _event_id(event: Event) -> str:
    raw = "\n".join(
        [
            event.event_provider,
            event.event_dataset,
            event.src_file,
            str(event.src_line),
            event.content_hash,
        ]
    )
    return hashlib.sha256(raw.encode()).hexdigest()


def seal_line(events: Iterable[Event], src_file: str, src_line: int) -> list[Event]:
    """Seal the events read from one source line.

    A line can hold several records, such as an OTLP export batch or an audit document.
    The event id comes from the line and the content hash, so two records in one line
    whose hashed fields match (two tool approvals in the same second) would share an id
    and the store would drop the second on insert. Each later copy gets its count in the
    line added to its id. The first keeps the id it always had, so re-reading a file into
    a case built earlier does not add the same events twice.
    """
    sealed: list[Event] = []
    seen: dict[str, int] = {}
    for event in events:
        event.seal(src_file, src_line)
        count = seen.get(event.event_id, 0)
        seen[event.event_id] = count + 1
        if count:
            event.event_id = hashlib.sha256(f"{event.event_id}\n{count}".encode()).hexdigest()
        sealed.append(event)
    return sealed


def stable_id(*parts: str) -> str:
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:32]


def token_fingerprint(value: str) -> str:
    return fingerprint(value)
