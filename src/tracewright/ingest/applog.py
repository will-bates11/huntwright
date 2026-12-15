"""Application error logs written as text: Java (Logback, Log4j, Spring Boot, Tomcat),
Python (logging, Django, Flask, Gunicorn), Ruby (Logger, Rails) and Node.js loggers that
put a time and a level at the start of each line.

An entry starts at a line that begins with a time and a level, in one of these forms:

- "2026-12-06 18:46:00.123  ERROR 1234 --- [exec-1] o.s.s.Filter : ..." (Spring Boot)
- "2026-12-06 18:46:00,123 [main] ERROR com.example.Api - ..." (Log4j, Logback)
- "2026-12-06 18:46:00,123 ERROR django.request: ..." and "[2026-12-06 18:46:00,123] ERROR
  in app: ..." (Python logging, Flask)
- "[2026-12-06 18:46:00 +0000] [1234] [ERROR] ..." (Gunicorn)
- "E, [2026-12-06T18:46:00.123456 #1234] ERROR -- : ..." (Ruby Logger, Rails)
- "06-Dec-2026 18:46:00.123 SEVERE [exec-1] org.apache..." (Tomcat)
- "2026-12-06 18:46:00,123 - ERROR [main] - ..." (Log4j with dashes, as ZooKeeper writes)
- "26/12/06 18:46:00 ERROR executor.Executor: ..." (Spark's two-digit year)
- "2026-12-06T18:46:00.123Z error: ..." (winston)
- "ERROR 2026-12-06 18:46:00,123 ..." (Django's verbose format)

Lines that follow without such a start (stack traces, tracebacks) belong to the entry
above them. Each entry is one event; its text is kept for keyword rules, and the
language the file was written from, read from its stack frames, says which framework's
rules apply.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo
from typing import Any

from tracewright.ingest.fields import text
from tracewright.jsonutil import dumps
from tracewright.models import Event

# The key a reader puts a parsed entry under. It cannot be a field of a JSON record that
# Tracewright reads, so other sources never reach this normalizer by accident.
APPLOG_KEY = "\x00tracewright.applog"

MESSAGE_CHARS = 8_000
# A stack trace longer than this keeps its first lines; the exception and the frames
# nearest it are at the top.
MAX_ENTRY_LINES = 200

_MONTHS = {name: index for index, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_STAMP = (
    r"(?P<stamp>\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?: ?(?:Z|[+-]\d\d:?\d\d))?"
    r"|\d\d-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-\d{4} \d\d:\d\d:\d\d(?:\.\d{1,9})?"
    r"|\d\d/\d\d/\d\d \d\d:\d\d:\d\d)"
)
_LEVEL = (
    r"(?P<level>TRACE|DEBUG|INFO|NOTICE|WARNING|WARN|ERROR|SEVERE|FATAL|CRITICAL|ALERT|EMERG"
    r"|(?:error|warn|info|debug|fatal)(?=:))"
)
# The level must come straight after the time, or after one thread or process token, so
# a syslog line ("<time> <host> <program>: ...") is never read as an application entry.
_HEAD = re.compile(
    r"(?:[DIWEFAU], )?\[?" + _STAMP + r"(?: #(?P<pid>\d{1,10}))?\]?"
    r"(?:\s+(?:\[[^\]\s]{0,80}\]|\d{1,10}))?"
    r"\s+(?:-\s+)?\[?" + _LEVEL + r"\]?(?=[\s:]|$)(?P<rest>.*)"
)
_LEVEL_FIRST = re.compile(_LEVEL + r"\s+\[?" + _STAMP + r"\]?(?=\s|$)(?P<rest>.*)")
_NUMERIC_ZONE = re.compile(r" ?([+-]\d\d):?(\d\d)$")

# Signs of the language a log was written from. Stack frames are the surest; package
# and framework names come next.
_LANGUAGE_SIGNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "java": (
        re.compile(r"^\s+at [\w$.<>]+\([\w$]+\.(?:java|kt|scala|groovy):\d+\)", re.MULTILINE),
        re.compile(r"\b(?:java|javax|jakarta|org\.springframework|org\.apache)\.[a-z]\w*\.\w"),
        re.compile(r" --- \["),
        re.compile(r"^\d\d-[A-Z][a-z]{2}-\d{4} \d\d:\d\d:\d\d(?:\.\d+)? SEVERE ", re.MULTILINE),
    ),
    "python": (
        re.compile(r"^Traceback \(most recent call last\):", re.MULTILINE),
        re.compile(r'^\s+File "[^"]{1,400}\.py", line \d+', re.MULTILINE),
        re.compile(r"\b(?:django|flask|gunicorn|sqlalchemy|psycopg2?|celery)\.[a-z_]"),
    ),
    "ruby": (
        re.compile(r"\.rb:\d+:in [`']"),
        re.compile(r"^[DIWEFAU], \[\d{4}-\d\d-\d\dT[\d:.]+ #\d+\]", re.MULTILINE),
        re.compile(r"\b(?:ActionController|ActiveRecord|ActionDispatch|ActiveSupport)::"),
    ),
    "nodejs": (
        re.compile(r"^\s+at (?:.{1,200} \()?(?:node:[\w/]+|[^\s()]{1,400}\.[cm]?js):\d+:\d+\)?$", re.MULTILINE),
        re.compile(r"\bnode:internal/"),
    ),
}


def head(line: str) -> re.Match[str] | None:
    """The time and level at the start of a line that opens an entry, if it opens one."""
    return _HEAD.match(line) or _LEVEL_FIRST.match(line)


def is_application_log(sample: str) -> bool:
    """Whether a file's first lines are an application log in one of the forms read.

    The first line must open an entry, or, for a file that starts inside a stack trace
    (as a rotated log can), two of the first 20 must.
    """
    lines = [stripped for stripped in (line.strip() for line in sample.split("\n")[:40]) if stripped][:20]
    if not lines or lines[0].startswith(("{", "[{", '["')):
        return False
    heads = sum(head(line) is not None for line in lines)
    return head(lines[0]) is not None or heads >= 2


def language(sample: str) -> str:
    """The language a log was written from, read from the signs in its first part, or
    "text" when none or more than one is clearly ahead."""
    scores = {
        name: sum(len(sign.findall(sample[:200_000])) for sign in signs) for name, signs in _LANGUAGE_SIGNS.items()
    }
    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    best, score = ranked[0]
    if score == 0 or ranked[1][1] * 2 >= score:
        return "text"
    return best


def parse_time(stamp: str, zone: tzinfo) -> datetime | None:
    """The time of an entry. A time without an offset is in the given zone."""
    value = stamp.replace(",", ".")
    offset = None
    if value.endswith("Z"):
        value, offset = value[:-1], "+00:00"
    else:
        found = _NUMERIC_ZONE.search(value)
        if found is not None and len(value) > 19:
            value, offset = value[: found.start()], f"{found.group(1)}:{found.group(2)}"
    if value[2:3] == "/" and value[5:6] == "/":
        value = f"20{value[0:2]}-{value[3:5]}-{value[6:8]}{value[8:]}"
    elif value[2:3] == "-" and value[3:6] in _MONTHS:
        value = f"{value[7:11]}-{_MONTHS[value[3:6]]:02d}-{value[0:2]}{value[11:]}"
    if "." in value:
        whole, fraction = value.split(".", 1)
        value = f"{whole}.{fraction[:6]}"
    try:
        parsed = datetime.fromisoformat(value.replace(" ", "T", 1) + (offset or ""))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=zone)


class EntryJoiner:
    """Gathers a log's lines into entries: a head line and the lines under it."""

    def __init__(self, zone: tzinfo, lang: str) -> None:
        self._zone = zone
        self._lang = lang
        self._lines: list[str] = []
        self._chars = 0
        self._match: re.Match[str] | None = None
        self._number = 0

    def add(self, number: int, line: str) -> tuple[tuple[int, dict[str, object]] | None, bool]:
        """Take one line. Returns a finished entry, if this line closed one, and whether
        the line had no entry to belong to."""
        found = head(line)
        if found is not None:
            done = self.finish()
            self._match = found
            self._number = number
            self._lines = [line]
            self._chars = len(line)
            return done, False
        if self._match is None:
            return None, bool(line.strip())
        if len(self._lines) < MAX_ENTRY_LINES and self._chars < MESSAGE_CHARS:
            self._lines.append(line)
            self._chars += len(line) + 1
        return None, False

    def finish(self) -> tuple[int, dict[str, object]] | None:
        if self._match is None:
            return None
        found = self._match
        self._match = None
        record: dict[str, object] = {
            "time": parse_time(found.group("stamp"), self._zone),
            "level": found.group("level").upper(),
            "message": "\n".join(self._lines).rstrip()[:MESSAGE_CHARS],
            "language": self._lang,
        }
        pid = found.groupdict().get("pid")
        if pid:
            record["pid"] = pid
        return self._number, {APPLOG_KEY: record}


_LEVELS = {"WARNING": "WARN", "SEVERE": "ERROR", "CRITICAL": "FATAL", "EMERG": "FATAL", "ALERT": "FATAL"}
# The class of the first exception named in an entry: Java and Python dotted names, Ruby
# constants (ActionController::BadRequest) and bare names ending in Exception or Error.
# Repeats are bounded so a long run of dotted words in attacker-written text cannot make
# the search quadratic, and only the start of an entry is searched.
_EXCEPTION = re.compile(r"\b(?:[A-Za-z_][\w$]{0,80}(?:\.|::)){0,12}[A-Z][\w$]{0,120}(?:Exception|Error)\b")
_RUBY_ERROR = re.compile(r"\b(?:Action\w{1,40}|Active\w{1,40})::[A-Z]\w{1,80}\b")
_ACTION_SEARCH_CHARS = 2_000


def applog_event(record: dict[str, Any]) -> Event | None:
    when = record.get("time")
    message = record.get("message")
    level = record.get("level")
    lang = record.get("language")
    if not isinstance(when, datetime) or not isinstance(message, str) or not isinstance(level, str):
        return None
    lang = lang if isinstance(lang, str) and lang in {*_LANGUAGE_SIGNS, "text"} else "text"
    start = message[:_ACTION_SEARCH_CHARS]
    found = _EXCEPTION.search(start) or _RUBY_ERROR.search(start)
    extra: dict[str, object] = {"level": _LEVELS.get(level, level)}
    pid = record.get("pid")
    if isinstance(pid, str) and pid.isdigit():
        extra["pid"] = pid
    return Event(
        event_time=when.astimezone(UTC).replace(tzinfo=None),
        event_category="application",
        event_action=text(found.group(0), 256) if found else _LEVELS.get(level, level).lower(),
        event_dataset="application",
        event_provider="applog",
        log_product="application",
        log_service=lang,
        message=message,
        extra=dumps(extra),
    )
