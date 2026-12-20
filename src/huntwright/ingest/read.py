"""Streaming readers for JSONL, NDJSON, JSON documents, TSV, Windows event XML, Windows
event log files (.evtx), Splunk's text rendering of Windows event logs, Linux audit
logs (audit.log and ausearch output), Linux syslog text files, and application error
logs written as text.

Malformed records are counted and skipped. A single bad line never aborts the file.
Line and element buffers are capped so one huge record cannot exhaust memory.
"""

from __future__ import annotations

import csv
import gzip
import io
import re
import xml.etree.ElementTree as ElementTree
import zlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, tzinfo
from pathlib import Path
from typing import BinaryIO, cast

from huntwright.files import is_syslog_name
from huntwright.ingest import applog, auditd, syslog
from huntwright.jsonutil import loads
from huntwright.schema import positional_fields

MAX_RECORD_BYTES = 8 * 1024 * 1024
_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class ReadError:
    line_no: int
    error: str


def open_bytes(path: Path) -> io.BufferedIOBase | gzip.GzipFile:
    if path.name.lower().endswith(".gz"):
        return gzip.open(path, "rb")
    return path.open("rb")


def iter_records(path: Path, *, text_zone: tzinfo = UTC) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    """Records of one file. text_zone applies to formats whose times carry no offset.

    A file that stops being readable part-way (a gzip cut off by an interrupted download,
    a disk error) ends with one ReadError, so the records before the break are kept.
    """
    last = 0
    try:
        for item in _records(path, text_zone):
            last = item.line_no if isinstance(item, ReadError) else item[0]
            yield item
    except (OSError, gzip.BadGzipFile, EOFError, zlib.error) as exc:
        yield ReadError(last + 1, type(exc).__name__)


def _records(path: Path, text_zone: tzinfo) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    name = path.name.lower()
    if name.endswith((".tsv", ".tsv.gz")):
        yield from _iter_tsv(path)
        return
    if name.endswith(".evtx"):
        yield from _iter_evtx(path)
        return
    try:
        handle = open_bytes(path)
    except (OSError, gzip.BadGzipFile, EOFError) as exc:
        yield ReadError(1, type(exc).__name__)
        return
    with handle:
        try:
            header = handle.read(64 * 1024)
        except (OSError, gzip.BadGzipFile, EOFError) as exc:
            yield ReadError(1, type(exc).__name__)
            return
        mode = _sniff(path, header)
        stream = _chain(header, handle)
        if mode == "syslog":
            yield from _iter_syslog(stream, text_zone, _written(path))
            return
        if mode == "applog":
            sample = header.decode("utf-8", "replace")
            yield from _iter_applog(stream, text_zone, applog.language(sample))
            return
        if mode == "lines":
            yield from _unwrap_splunk(_iter_lines(stream), text_zone, _written(path))
        elif mode == "xml":
            yield from _iter_xml_events(stream)
        elif mode == "winevent_text":
            yield from _iter_winevent_text(stream, text_zone)
        elif mode == "auditd":
            yield from _iter_auditd(stream, text_zone)
        elif mode == "unknown":
            yield ReadError(1, "unrecognized_format")
        else:
            yield from _unwrap_splunk(_iter_document(stream), text_zone, _written(path))


# Splunk's search export (`splunk search -output json` and the REST export endpoint)
# writes one {"preview": ..., "result": {...}} object per event; the results endpoint
# puts the rows in a "results" list. The event as it was indexed is in _raw, and _time
# is Splunk's reading of its time, with an offset.
_SPLUNK_ROW_KEYS = frozenset({"preview", "offset", "init_offset", "result", "lastrow", "messages", "fields"})


def _splunk_row(obj: dict[str, object]) -> dict[str, object] | None:
    result = obj.get("result")
    if isinstance(result, dict) and obj.keys() <= _SPLUNK_ROW_KEYS:
        return result
    if isinstance(obj.get("_raw"), str) and ("_time" in obj or "_cd" in obj or "sourcetype" in obj):
        return obj
    return None


def _splunk_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        if value.replace(".", "", 1).isdigit():
            return datetime.fromtimestamp(float(value), UTC)
        when = datetime.fromisoformat(value)
    except (ValueError, OverflowError, OSError):
        return None
    # A time without an offset says nothing about its zone, so it is not trusted over _raw.
    return when.astimezone(UTC) if when.tzinfo is not None else None


def _unwrap_splunk(
    records: Iterator[tuple[int, dict[str, object]] | ReadError], zone: tzinfo, reference: datetime
) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    """Replace each Splunk export row by the event in its _raw, read as its own format.

    Rows without _raw are a table of search fields with no event behind them; they pass
    through unchanged, and the normalizer skips them as before.
    """
    joiner: auditd.EventJoiner | None = None
    for item in records:
        if isinstance(item, ReadError):
            yield item
            continue
        number, obj = item
        row = _splunk_row(obj)
        raw = row.get("_raw") if row is not None else None
        if not isinstance(raw, str):
            yield item
            continue
        text = raw.strip()
        if len(text) > MAX_RECORD_BYTES:
            yield ReadError(number, "line_too_large")
            continue
        when = _splunk_time(row.get("_time")) if row is not None else None
        if text.startswith("{"):
            yield from _parse_line(number, text.encode("utf-8"))
        elif text.startswith("<Event"):
            parsed = parse_event_xml(text.encode("utf-8"))
            yield (number, parsed) if parsed is not None else ReadError(number, "xml")
        elif _WINEVENT_TEXT_START.match(text.split("\n", 1)[0].rstrip("\r")) and "LogName=" in text:
            event = _parse_winevent_text(number, [line.rstrip("\r") for line in text.split("\n")], zone)
            if when is not None and not isinstance(event, ReadError):
                # Splunk applied the forwarder's zone when it indexed the event.
                event[1]["TimeGenerated"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
            yield event
        elif auditd.parse_line(text.split("\n", 1)[0], zone) is not None:
            joiner = joiner or auditd.EventJoiner()
            for line in text.split("\n"):
                record = auditd.parse_line(line.strip(), zone)
                if record is None:
                    yield ReadError(number, "auditd")
                    continue
                for ready_number, ready in joiner.add(number, record):
                    yield ready_number, {auditd.AUDITD_KEY: ready}
        elif (line_record := syslog.parse_line(text.split("\n", 1)[0], zone, reference, tagged=True)) is not None:
            if when is not None:
                # Classic syslog lines carry no year or zone; Splunk's _time has both.
                line_record["time"] = when
            yield number, {syslog.SYSLOG_KEY: line_record}
        else:
            yield ReadError(number, "splunk_raw_unrecognized")
    if joiner is not None:
        for ready_number, ready in joiner.flush():
            yield ready_number, {auditd.AUDITD_KEY: ready}


def _chain(header: bytes, handle: io.BufferedIOBase) -> Iterator[bytes]:
    yield header
    while True:
        chunk = handle.read(_CHUNK)
        if not chunk:
            break
        yield chunk


def _sniff(path: Path, header: bytes) -> str:
    name = path.name.lower()
    if name.endswith((".jsonl", ".jsonl.gz", ".ndjson", ".ndjson.gz")):
        return "lines"
    sample = header.lstrip(b"\xef\xbb\xbf \t\r\n")
    if sample.startswith((b"<Event", b"<?xml")):
        return "xml"
    if _WINEVENT_TEXT_HEAD.match(sample):
        return "winevent_text"
    if _is_auditd(sample):
        return "auditd"
    # Before syslog: an application log line has a level where syslog has its host.
    if applog.is_application_log(sample.decode("utf-8", "replace")):
        return "applog"
    if _is_syslog(sample):
        return "syslog"
    if is_syslog_name(path):
        # A file named like a system log that holds something else is not read as JSON.
        return "unknown"
    if b"\n" in sample:
        # Split the stripped sample so leading blank lines do not hide line-delimited JSON.
        first, rest = sample.split(b"\n", 1)
        if first.strip().endswith(b"}") and rest.lstrip().startswith(b"{"):
            return "lines"
    if sample.startswith(b"[") or sample.startswith(b"{"):
        return "document"
    # A .log file is read only when its content is one of the formats above. Other text
    # logs would otherwise produce one JSON error per line.
    if name.endswith((".log", ".log.gz")):
        return "unknown"
    return "lines"


def _is_auditd(sample: bytes) -> bool:
    # ausearch prints a separator and a time line before each event, so the first
    # record can be a few lines down.
    for raw in sample.split(b"\n")[:8]:
        line = raw.decode("utf-8", "replace").strip()
        if auditd.skippable(line):
            continue
        return auditd.is_audit_line(line)
    return False


def _is_syslog(sample: bytes) -> bool:
    lines = [line for line in (raw.decode("utf-8", "replace").strip() for raw in sample.split(b"\n")[:12]) if line]
    lines = [line for line in lines if not syslog.skippable(line)][:8]
    if not lines or not syslog.is_syslog_line(lines[0]):
        return False
    # The first line has a program tag; daemons that write none ("syslogd 1.4.1: restart.")
    # still carry the time and host. The last line of the sample may be cut, so most
    # lines, not all, must read.
    return sum(syslog.has_syslog_header(line) for line in lines) * 4 >= len(lines) * 3


def _written(path: Path) -> datetime:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, UTC)
    except (OSError, OverflowError, ValueError):
        return datetime.now(UTC)


def _iter_syslog(
    chunks: Iterator[bytes], zone: tzinfo, reference: datetime
) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    for number, raw in enumerate(_text_lines(chunks), start=1):
        line = raw.decode("utf-8", "replace").strip()
        if not line or syslog.skippable(line):
            continue
        record = syslog.parse_line(line, zone, reference)
        if record is None:
            yield ReadError(number, "syslog")
            continue
        yield number, {syslog.SYSLOG_KEY: record}


def _iter_applog(
    chunks: Iterator[bytes], zone: tzinfo, lang: str
) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    joiner = applog.EntryJoiner(zone, lang)
    for number, raw in enumerate(_text_lines(chunks), start=1):
        done, orphan = joiner.add(number, raw.decode("utf-8", "replace").rstrip("\r"))
        if done is not None:
            yield _timed_entry(done)
        if orphan:
            # Text before the first entry has no time to place it at.
            yield ReadError(number, "applog")
    last = joiner.finish()
    if last is not None:
        yield _timed_entry(last)


def _timed_entry(entry: tuple[int, dict[str, object]]) -> tuple[int, dict[str, object]] | ReadError:
    number, record = entry
    body = record[applog.APPLOG_KEY]
    if not isinstance(body, dict) or body.get("time") is None:
        # A head with an impossible date (month 13) is reported, not stored at a made-up time.
        return ReadError(number, "applog_time")
    return entry


def _iter_auditd(chunks: Iterator[bytes], zone: tzinfo) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    joiner = auditd.EventJoiner()
    for number, raw in enumerate(_text_lines(chunks), start=1):
        line = raw.decode("utf-8", "replace").strip()
        if auditd.skippable(line):
            continue
        record = auditd.parse_line(line, zone)
        if record is None:
            yield ReadError(number, "auditd")
            continue
        for ready_number, ready in joiner.add(number, record):
            yield ready_number, {auditd.AUDITD_KEY: ready}
    for ready_number, ready in joiner.flush():
        yield ready_number, {auditd.AUDITD_KEY: ready}


def _iter_lines(chunks: Iterator[bytes]) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    buf = bytearray()
    line_no = 0
    for chunk in chunks:
        buf.extend(chunk)
        while True:
            idx = buf.find(b"\n")
            if idx < 0:
                break
            raw = bytes(buf[:idx])
            del buf[: idx + 1]
            line_no += 1
            yield from _parse_line(line_no, raw)
        if len(buf) > MAX_RECORD_BYTES:
            line_no += 1
            yield ReadError(line_no, "line_too_large")
            buf.clear()
            # Discard until the next newline so the following record can still parse.
            discarding = True
            for extra in chunks:
                nl = extra.find(b"\n")
                if nl >= 0:
                    buf.extend(extra[nl + 1 :])
                    discarding = False
                    break
            if discarding:
                return
    if buf.strip():
        line_no += 1
        if len(buf) > MAX_RECORD_BYTES:
            yield ReadError(line_no, "line_too_large")
        else:
            yield from _parse_line(line_no, bytes(buf))


def _line_records(obj: dict[str, object]) -> list[object] | None:
    """The record list of a line that is a whole CloudTrail log file or Azure export.

    CloudTrail log files hold their records under Records, and Azure diagnostic exports
    under records; joining such files puts one per line. Only an object whose single key
    is that list is unwrapped, so an event that carries a records field of its own is
    still read as one event.
    """
    if len(obj) != 1:
        return None
    key, value = next(iter(obj.items()))
    if key.lower() != "records" or not isinstance(value, list):
        return None
    return value


def _parse_line(line_no: int, raw: bytes) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    stripped = raw.strip()
    if not stripped or stripped.startswith(b"#"):
        return
    if stripped.startswith(b"\xef\xbb\xbf"):
        stripped = stripped[3:]
    try:
        obj = loads(stripped)
    except ValueError:
        yield ReadError(line_no, "json")
        return
    if isinstance(obj, dict):
        records = _line_records(obj)
        if records is None:
            yield line_no, obj
            return
        obj = records
    if isinstance(obj, list):
        for _index, item in enumerate(obj, start=1):
            if isinstance(item, dict):
                yield line_no, item
            else:
                yield ReadError(line_no, "non_object")
        if not obj:
            return
        return
    yield ReadError(line_no, "non_object")


def _iter_tsv(path: Path) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    try:
        raw = open_bytes(path)
    except (OSError, gzip.BadGzipFile, EOFError) as exc:
        yield ReadError(1, type(exc).__name__)
        return
    with raw:
        try:
            text = io.TextIOWrapper(cast(BinaryIO, raw), encoding="utf-8", errors="replace", newline="")
            reader = csv.DictReader(text, delimiter="\t")
            fieldnames = [name for name in (reader.fieldnames or []) if name]
            width = len(fieldnames)
            for index, row in enumerate(reader, start=2):
                if row is None:
                    yield ReadError(index, "truncated")
                    continue
                filled = sum(1 for key in fieldnames if row.get(key) not in (None, ""))
                # A row that lost most of its columns is not a usable record.
                if width >= 2 and filled * 2 < width:
                    yield ReadError(index, "truncated")
                    continue
                yield index, {key: value for key, value in row.items() if key and value not in (None, "")}
        except (OSError, csv.Error, gzip.BadGzipFile) as exc:
            yield ReadError(1, type(exc).__name__)


def _iter_document(chunks: Iterator[bytes]) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    scanner = _DocumentScanner()
    for chunk in chunks:
        scanner.feed(chunk)
        yield from scanner.out
        scanner.out.clear()
        if scanner.done:
            break
    yield from scanner.finish()


# Only these keys hold a list of records (CloudTrail and Azure exports use Records or
# value, the Google Reports API uses items, the Cloud Logging API uses entries, and
# Splunk's results endpoint uses results). Any other
# array (ExtendedProperties, a list of targets) belongs to a single record, and the whole
# object is that record.
_WRAPPER_KEY = re.compile(rb'"(?i:records|value|items|entries|results)"\s*:\s*\[$')


class _DocumentScanner:
    """Pull objects out of a JSON array, a records/value/items/entries wrapper, or a single object.

    The scanner only understands enough structure to slice values. Each slice is parsed
    as JSON. A bad slice becomes a ReadError and scanning continues when the braces
    still balance. Several top-level values one after another, such as CloudTrail log
    files joined into one file, are each read in turn; anything else after a value is
    reported as trailing data.
    """

    def __init__(self) -> None:
        self.depth = 0
        self.in_str = False
        self.esc = False
        self.mode = "seek"  # seek, wrapper, array, capture, tail, done
        self.array_depth = 0
        self.buf = bytearray()
        self.index = 0
        self.out: list[tuple[int, dict[str, object]] | ReadError] = []
        self.done = False
        # Top-level values read so far, and the record count when the current one began.
        self.values = 0
        self.value_index = 0

    def feed(self, chunk: bytes) -> int:
        """Scan a chunk and return how many of its bytes were consumed."""
        for position, byte in enumerate(chunk):
            if self.done:
                return position
            self._one(byte)
        return len(chunk)

    def finish(self) -> list[tuple[int, dict[str, object]] | ReadError]:
        if self.mode == "capture":
            self.out.append(ReadError(self.index + 1, "truncated"))
        elif self.mode == "wrapper" and self.depth == 0 and self.buf:
            self._emit()
        elif self.mode in {"wrapper", "array"} and self.depth != 0 and self.index == self.value_index:
            self.out.append(ReadError(self.index + 1, "truncated"))
        self.done = True
        self.mode = "done"
        return self.out

    def _emit(self) -> None:
        self.index += 1
        raw = bytes(self.buf)
        self.buf.clear()
        try:
            obj = loads(raw)
        except ValueError:
            self.out.append(ReadError(self.index, "json"))
            return
        if isinstance(obj, dict):
            self.out.append((self.index, obj))
        else:
            self.out.append(ReadError(self.index, "non_object"))

    def _append(self, byte: int) -> bool:
        self.buf.append(byte)
        if len(self.buf) > MAX_RECORD_BYTES:
            self.index += 1
            self.out.append(ReadError(self.index, "too_large"))
            self.done = True
            self.mode = "done"
            return False
        return True

    def _one(self, byte: int) -> None:
        if self.in_str:
            if self.mode in {"capture", "wrapper"}:
                if not self._append(byte):
                    return
            if self.esc:
                self.esc = False
            elif byte == 0x5C:
                self.esc = True
            elif byte == 0x22:
                self.in_str = False
                if self.mode == "capture" and self.depth == self.array_depth:
                    self.mode = "array"
                    self.buf.clear()
                    self.index += 1
                    self.out.append(ReadError(self.index, "non_object"))
            return
        if byte == 0x22:
            self.in_str = True
            if self.mode == "array":
                self.mode = "capture"
                self.buf = bytearray(b'"')
                return
            if self.mode in {"capture", "wrapper"} and not self._append(byte):
                return
            return
        if self.mode == "seek":
            if byte in (0x20, 9, 10, 13):
                return
            self.value_index = self.index
            if byte == 0x5B:
                self.mode = "array"
                self.depth = 1
                self.array_depth = 1
                return
            if byte == 0x7B:
                self.mode = "wrapper"
                self.depth = 1
                self.buf = bytearray(b"{")
                return
            self.out.append(ReadError(self.index + 1, "trailing_data" if self.values else "not_json"))
            self.done = True
            self.mode = "done"
            return
        if byte in (0x20, 9, 10, 13):
            if self.mode in {"capture", "wrapper"}:
                self._append(byte)
            return
        if self.mode == "array":
            if byte == 0x5D and self.depth == self.array_depth:
                self._array_closed()
                return
            if byte == 0x2C:
                return
            if byte not in (0x7B, 0x5B):
                # Scalars are not events. Skip them without failing the file.
                self.mode = "skip_scalar"
                return
            self.mode = "capture"
            self.buf = bytearray()
            self._capture(byte)
            return
        if self.mode == "skip_scalar":
            if byte == 0x2C:
                self.mode = "array"
                return
            if byte == 0x5D and self.depth == self.array_depth:
                self._array_closed()
            return
        if self.mode == "wrapper":
            if not self._append(byte):
                return
            if byte in (0x7B, 0x5B):
                self.depth += 1
                if byte == 0x5B and self.depth == 2 and _WRAPPER_KEY.search(self.buf[-256:]):
                    self.buf.clear()
                    self.mode = "array"
                    self.array_depth = self.depth
                return
            if byte in (0x7D, 0x5D):
                self.depth -= 1
                if self.depth == 0:
                    self._emit()
                    self._value_closed()
            return
        if self.mode == "tail":
            # The rest of a wrapper object after its records array.
            if byte in (0x7B, 0x5B):
                self.depth += 1
            elif byte in (0x7D, 0x5D):
                self.depth -= 1
                if self.depth == 0:
                    self._value_closed()
            return
        if self.mode == "capture":
            self._capture(byte)

    def _array_closed(self) -> None:
        if self.array_depth == 1:
            self._value_closed()
        else:
            self.mode = "tail"
            self.depth = self.array_depth - 1

    def _value_closed(self) -> None:
        self.values += 1
        self.mode = "seek"
        self.depth = 0
        self.array_depth = 0

    def _capture(self, byte: int) -> None:
        if not self._append(byte):
            return
        if byte in (0x7B, 0x5B):
            self.depth += 1
            return
        if byte in (0x7D, 0x5D):
            self.depth -= 1
            if self.depth == self.array_depth:
                self._emit()
                self.mode = "array"
            return
        # A captured JSON string (a non-object element) ends at comma or array close,
        # but those bytes are only seen when not in a string. If depth never rose, the
        # value is a string element. End it when the closing quote already flipped in_str.
        if self.depth == self.array_depth and byte == 0x22 and not self.in_str:
            self.mode = "array"
            self.buf.clear()
            self.index += 1
            self.out.append(ReadError(self.index, "non_object"))


# Windows event XML as wevtutil qe /f:xml or Get-WinEvent ToXml() writes it: <Event>
# elements one after another, with or without an <Events> root.
_EVENT_OPEN = re.compile(rb"<Event[\s>]")
_EVENT_CLOSE = b"</Event>"
_MAX_EVENT_FIELDS = 200
_MAX_FIELD_CHARS = 32_000
# The log each of these providers writes to. Windows always names the log in Channel, but
# XML that was trimmed, converted or written by hand can leave it out, and then only the
# provider says which log an event is from. Providers that write to more than one log
# (Microsoft-Windows-Eventlog, for one) are not listed.
_PROVIDER_CHANNELS = {
    "microsoft-windows-sysmon": "Microsoft-Windows-Sysmon/Operational",
    "microsoft-windows-security-auditing": "Security",
    "microsoft-windows-powershell": "Microsoft-Windows-PowerShell/Operational",
    "powershell": "Windows PowerShell",
    "service control manager": "System",
    "microsoft-windows-windows defender": "Microsoft-Windows-Windows Defender/Operational",
    "microsoft-windows-taskscheduler": "Microsoft-Windows-TaskScheduler/Operational",
    "microsoft-windows-wmi-activity": "Microsoft-Windows-WMI-Activity/Operational",
}


def _iter_xml_events(chunks: Iterator[bytes]) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    buf = bytearray()
    number = 0
    for chunk in chunks:
        buf.extend(chunk)
        while True:
            start = _EVENT_OPEN.search(buf)
            if start is None:
                # Keep a short tail in case an opening tag spans two chunks.
                del buf[: max(0, len(buf) - 16)]
                break
            end = buf.find(_EVENT_CLOSE, start.start())
            if end < 0:
                if len(buf) - start.start() > MAX_RECORD_BYTES:
                    number += 1
                    yield ReadError(number, "line_too_large")
                    del buf[: start.end()]
                    continue
                del buf[: start.start()]
                break
            raw = bytes(buf[start.start() : end + len(_EVENT_CLOSE)])
            del buf[: end + len(_EVENT_CLOSE)]
            number += 1
            yield from _parse_event_xml(number, raw)


# Consecutive unreadable records after which an .evtx file is treated as not a log.
_EVTX_MAX_CONSECUTIVE_ERRORS = 10_000


def _iter_evtx(path: Path) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    """Records of a Windows .evtx file, rendered to event XML and read like an XML export.

    The binary format is parsed by the evtx package (Rust), an optional dependency. Each
    record renders inside one 64 KiB chunk, so a record cannot grow past the XML cap. A
    record or chunk that cannot be parsed is counted and the rest of the file is read.
    """
    try:
        from evtx import PyEvtxParser
    except ImportError:
        yield ReadError(1, "evtx_reader_missing")
        return
    try:
        records = PyEvtxParser(str(path), indent=False).records()
    except (OSError, RuntimeError, ValueError):
        yield ReadError(1, "evtx")
        return
    number = 0
    failures = 0
    while True:
        try:
            record = next(records)
        except StopIteration:
            return
        except (OSError, RuntimeError, ValueError):
            number += 1
            failures += 1
            yield ReadError(number, "evtx_record")
            if failures >= _EVTX_MAX_CONSECUTIVE_ERRORS:
                yield ReadError(number, "evtx_too_many_errors")
                return
            continue
        number += 1
        failures = 0
        data = record.get("data") if isinstance(record, dict) else None
        if not isinstance(data, str):
            yield ReadError(number, "evtx_record")
            continue
        raw = data.encode("utf-8", "replace")
        if len(raw) > MAX_RECORD_BYTES:
            yield ReadError(number, "line_too_large")
            continue
        yield from _parse_event_xml(number, raw)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_event_xml(number: int, raw: bytes) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    # Event XML never declares a DTD. Refusing one keeps entity expansion out of the parser.
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
        yield ReadError(number, "xml_dtd")
        return
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError:
        yield ReadError(number, "xml")
        return
    record: dict[str, object] = {}
    data: list[str] = []
    unnamed: list[str] = []
    # Every unnamed value in order, empty ones included, so a provider whose fields are
    # known by position can be named.
    positions: list[str] = []
    for element in root.iter():
        name = _local(element.tag)
        if name == "Data" and len(record) < _MAX_EVENT_FIELDS:
            field = element.get("Name")
            value = (element.text or "")[:_MAX_FIELD_CHARS]
            if field and field not in record:
                record[field] = value
                data.append(f'<Data Name="{_escape(field)}">{_escape(value)}</Data>')
            elif not field and len(positions) < _MAX_EVENT_FIELDS:
                positions.append(value)
            if not field and value and len(unnamed) < _MAX_EVENT_FIELDS:
                # Classic providers (most Application log sources) write their values
                # as unnamed Data elements. Sigma rules read them together as Data.
                unnamed.append(value)
                data.append(f"<Data>{_escape(value)}</Data>")
        elif name == "UserData":
            # Some System events (a cleared log, for one) keep their fields in UserData.
            for leaf in element.iter():
                if leaf is element or len(leaf) or len(record) >= _MAX_EVENT_FIELDS:
                    continue
                field = _local(leaf.tag)
                if field not in record and leaf.text and leaf.text.strip():
                    record[field] = leaf.text.strip()[:_MAX_FIELD_CHARS]
        elif name == "Provider":
            record.setdefault("Provider", element.get("Name") or "")
        elif name == "TimeCreated":
            record.setdefault("TimeGenerated", element.get("SystemTime") or "")
        elif name in {"EventID", "Computer", "Channel", "EventRecordID", "Level", "Keywords"}:
            # System comes first. A later element of the same name (UserData of a
            # cleared-log event has its own Channel) must not replace it.
            record.setdefault(name, (element.text or "").strip())
    if "EventID" not in record:
        yield ReadError(number, "xml_no_event_id")
        return
    if not record.get("Channel"):
        # Always present, even when empty: it is what marks the record as a Windows event
        # to the normalizer, so one from an unlisted provider is still stored as Windows.
        record["Channel"] = _PROVIDER_CHANNELS.get(str(record.get("Provider") or "").strip().lower(), "")
    if unnamed and "Data" not in record:
        record["Data"] = " ".join(unnamed)[:_MAX_FIELD_CHARS]
    for field, value in positional_fields(record.get("Provider"), record.get("EventID"), positions).items():
        record.setdefault(field, value)
    record["EventData"] = "<EventData>" + "".join(data) + "</EventData>"
    yield number, record


def parse_event_xml(raw: bytes) -> dict[str, object] | None:
    """The fields of one event XML element, or None when it cannot be read.

    For event XML that arrives inside another record, such as Sysmon for Linux events
    forwarded through syslog. The same limits apply as for an XML export.
    """
    for item in _parse_event_xml(1, raw):
        if isinstance(item, ReadError):
            return None
        return item[1]
    return None


def _escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


# Splunk's classic rendering of Windows event logs (WinEventLog source types): a local
# timestamp line, KEY=value header lines, then Message= and the rendered message text.
_WINEVENT_TEXT_HEAD = re.compile(rb"\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2} [AP]M\r?\n(?:[A-Za-z]+=[^\n]*\n)*LogName=")
_WINEVENT_TEXT_START = re.compile(r"(\d{2})/(\d{2})/(\d{4}) (\d{2}):(\d{2}):(\d{2}) ([AP]M)$")
_WINEVENT_TEXT_HEADER = re.compile(r"([A-Za-z]+)=(.*)$")
_WINEVENT_TEXT_FIELD = re.compile(r"(\s*)([A-Za-z][A-Za-z0-9 ()/.\-]{0,60}):\s*(.*)$")
_WINEVENT_TEXT_MAX_LINES = 5000
_WINEVENT_HEADER_NAMES = {
    "LogName": "Channel",
    "EventCode": "EventID",
    "ComputerName": "Computer",
    "RecordNumber": "EventRecordID",
    "SourceName": "Provider",
}
# The message text uses display names. These are the event schema names that the
# XML rendering and Sentinel's SecurityEvent use for the same values.
_WINEVENT_FIELD_NAMES = {
    "Service Name": "ServiceName",
    "Client Address": "IpAddress",
    "Source Network Address": "IpAddress",
    "Client Port": "IpPort",
    "Source Port": "IpPort",
    "Ticket Encryption Type": "TicketEncryptionType",
    "Ticket Options": "TicketOptions",
    "Failure Code": "Status",
    "Error Code": "Status",
    "Status": "Status",
    "Sub Status": "SubStatus",
    "Logon Type": "LogonType",
    "Logon Process": "LogonProcessName",
    "Authentication Package": "AuthenticationPackageName",
    "Workstation Name": "WorkstationName",
    "Source Workstation": "Workstation",
    "Logon Account": "TargetUserName",
    "New Process Name": "NewProcessName",
    "Process Command Line": "CommandLine",
    "Creator Process Name": "ParentProcessName",
    "Process Name": "ProcessName",
}
# "Account Name" means a different account in each section of the message.
_WINEVENT_SUBJECT_SECTIONS = frozenset({"subject", "creator subject"})
_WINEVENT_TARGET_SECTIONS = frozenset(
    {"new logon", "target subject", "account information", "account for which logon failed", "target account"}
)


def _iter_winevent_text(chunks: Iterator[bytes], zone: tzinfo) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    lines: list[str] = []
    size = 0
    number = 0
    oversized = False
    for raw in _text_lines(chunks):
        line = raw.decode("utf-8", "replace").rstrip("\r")
        if _WINEVENT_TEXT_START.match(line):
            if lines or oversized:
                number += 1
                yield ReadError(number, "line_too_large") if oversized else _parse_winevent_text(number, lines, zone)
            lines, size, oversized = [line], len(raw), False
            continue
        if oversized or not lines:
            continue
        size += len(raw)
        if size > MAX_RECORD_BYTES or len(lines) >= _WINEVENT_TEXT_MAX_LINES:
            lines, oversized = [], True
            continue
        lines.append(line)
    if lines or oversized:
        number += 1
        yield ReadError(number, "line_too_large") if oversized else _parse_winevent_text(number, lines, zone)


def _text_lines(chunks: Iterator[bytes]) -> Iterator[bytes]:
    """Lines of a stream, with any line longer than MAX_RECORD_BYTES cut to that size."""
    buf = bytearray()
    skipping = False
    for chunk in chunks:
        buf.extend(chunk)
        while True:
            idx = buf.find(b"\n")
            if idx < 0:
                if len(buf) > MAX_RECORD_BYTES:
                    if not skipping:
                        yield bytes(buf[:MAX_RECORD_BYTES])
                    skipping = True
                    buf.clear()
                break
            if not skipping:
                yield bytes(buf[:idx])
            skipping = False
            del buf[: idx + 1]
    if buf and not skipping:
        yield bytes(buf)


def _parse_winevent_text(number: int, lines: list[str], zone: tzinfo) -> tuple[int, dict[str, object]] | ReadError:
    start = _WINEVENT_TEXT_START.match(lines[0])
    if start is None:
        return ReadError(number, "winevent_text")
    month, day, year, hour, minute, second, half = start.groups()
    hour_24 = int(hour) % 12 + (12 if half == "PM" else 0)
    # The rendering carries no offset, so the caller names the forwarder's zone (UTC by
    # default). In a repeated hour at the end of daylight time the first one is taken.
    try:
        local = datetime(int(year), int(month), int(day), hour_24, int(minute), int(second), tzinfo=zone)
    except ValueError:
        return ReadError(number, "winevent_text_time")
    utc = local.astimezone(UTC)
    record: dict[str, object] = {"TimeGenerated": utc.strftime("%Y-%m-%dT%H:%M:%SZ")}
    index = 1
    while index < len(lines):
        header = _WINEVENT_TEXT_HEADER.match(lines[index])
        if header is None:
            break
        key, value = header.groups()
        index += 1
        if key == "Message":
            lines = [value, *lines[index:]]
            index = 0
            break
        record.setdefault(_WINEVENT_HEADER_NAMES.get(key, key), value.strip())
    else:
        lines = []
        index = 0
    if "EventID" not in record:
        return ReadError(number, "winevent_text_no_event_id")
    message: list[str] = []
    names: list[str] = []
    section = ""
    last: str | None = None
    for line in lines[index:]:
        if len(message) < 200:
            message.append(line)
        match = _WINEVENT_TEXT_FIELD.match(line)
        if match is None:
            # An indented line with no label continues the field above it, as the
            # rights listed under Properties in event 4662 do. A blank line ends it.
            extra = line.strip()
            if not extra:
                last = None
            elif last is not None and line[:1] in {" ", "\t"}:
                record[last] = f"{record[last]} {extra}"[:_MAX_FIELD_CHARS]
            continue
        indent, label, value = match.groups()
        label = label.strip()
        value = value.strip()[:_MAX_FIELD_CHARS]
        last = None
        if not value:
            if not indent:
                section = label.lower()
            continue
        name = _winevent_field_name(section, label)
        if name and name not in record and len(names) < _MAX_EVENT_FIELDS:
            names.append(name)
            record[name] = value
            last = name
    record["Message"] = "\n".join(message)[:_MAX_FIELD_CHARS]
    data = "".join(f'<Data Name="{_escape(name)}">{_escape(str(record[name]))}</Data>' for name in names)
    record["EventData"] = "<EventData>" + data + "</EventData>"
    return number, record


def _winevent_field_name(section: str, label: str) -> str | None:
    if label in {"Account Name", "Account Domain"}:
        suffix = "UserName" if label == "Account Name" else "DomainName"
        if section in _WINEVENT_SUBJECT_SECTIONS:
            return "Subject" + suffix
        if section in _WINEVENT_TARGET_SECTIONS:
            return "Target" + suffix
        return None
    mapped = _WINEVENT_FIELD_NAMES.get(label)
    if mapped:
        return mapped
    # Sysmon and most other providers render the schema name itself (Image, CommandLine).
    compact = "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z0-9]+", label) if part)
    return compact or None
