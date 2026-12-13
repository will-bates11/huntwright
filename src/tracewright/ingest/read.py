"""Streaming readers for JSONL, NDJSON, JSON documents, TSV, and Windows event XML.

Malformed records are counted and skipped. A single bad line never aborts the file.
Line and element buffers are capped so one huge record cannot exhaust memory.
"""

from __future__ import annotations

import csv
import gzip
import io
import re
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, cast

from tracewright.jsonutil import loads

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


def iter_records(path: Path) -> Iterator[tuple[int, dict[str, object]] | ReadError]:
    name = path.name.lower()
    if name.endswith((".tsv", ".tsv.gz")):
        yield from _iter_tsv(path)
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
        if mode == "lines":
            yield from _iter_lines(stream)
        elif mode == "xml":
            yield from _iter_xml_events(stream)
        else:
            yield from _iter_document(stream)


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
    if b"\n" in header:
        first, rest = header.split(b"\n", 1)
        if first.strip().endswith(b"}") and rest.lstrip().startswith(b"{"):
            return "lines"
    if sample.startswith(b"[") or sample.startswith(b"{"):
        return "document"
    return "lines"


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
        yield line_no, obj
        return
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
        if scanner.done and scanner.mode == "done":
            break
    yield from scanner.finish()


class _DocumentScanner:
    """Pull objects out of a JSON array or a wrapper object with a records/value array.

    The scanner only understands enough structure to slice values. Each slice is parsed
    as JSON. A bad slice becomes a ReadError and scanning continues when the braces
    still balance.
    """

    def __init__(self) -> None:
        self.depth = 0
        self.in_str = False
        self.esc = False
        self.mode = "seek"  # seek, wrapper, array, capture, done
        self.array_depth = 0
        self.buf = bytearray()
        self.index = 0
        self.out: list[tuple[int, dict[str, object]] | ReadError] = []
        self.done = False

    def feed(self, chunk: bytes) -> None:
        for byte in chunk:
            if self.done:
                return
            self._one(byte)

    def finish(self) -> list[tuple[int, dict[str, object]] | ReadError]:
        if self.mode == "capture":
            self.out.append(ReadError(self.index + 1, "truncated"))
        elif self.mode == "wrapper" and self.depth == 0 and self.buf:
            self._emit()
        elif self.mode in {"wrapper", "array"} and self.depth != 0 and not self.out:
            self.out.append(ReadError(1, "truncated"))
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
            self.out.append(ReadError(1, "not_json"))
            self.done = True
            self.mode = "done"
            return
        if byte in (0x20, 9, 10, 13):
            if self.mode in {"capture", "wrapper"}:
                self._append(byte)
            return
        if self.mode == "array":
            if byte == 0x5D and self.depth == self.array_depth:
                self.mode = "done"
                self.done = True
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
                self.mode = "done"
                self.done = True
            return
        if self.mode == "wrapper":
            if not self._append(byte):
                return
            if byte in (0x7B, 0x5B):
                self.depth += 1
                if byte == 0x5B and self.depth == 2:
                    self.buf.clear()
                    self.mode = "array"
                    self.array_depth = self.depth
                return
            if byte in (0x7D, 0x5D):
                self.depth -= 1
                if self.depth == 0:
                    self._emit()
                    self.mode = "done"
                    self.done = True
            return
        if self.mode == "capture":
            self._capture(byte)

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
    for element in root.iter():
        name = _local(element.tag)
        if name == "Data" and len(record) < _MAX_EVENT_FIELDS:
            field = element.get("Name")
            value = (element.text or "")[:_MAX_FIELD_CHARS]
            if field and field not in record:
                record[field] = value
                data.append(f'<Data Name="{_escape(field)}">{_escape(value)}</Data>')
        elif name == "Provider":
            record.setdefault("Provider", element.get("Name") or "")
        elif name == "TimeCreated":
            record["TimeGenerated"] = element.get("SystemTime") or ""
        elif name in {"EventID", "Computer", "Channel", "EventRecordID"}:
            record[name] = (element.text or "").strip()
    if "EventID" not in record:
        yield ReadError(number, "xml_no_event_id")
        return
    record["EventData"] = "<EventData>" + "".join(data) + "</EventData>"
    yield number, record


def _escape(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
