"""Community Sigma rules for application error logs, run on JSON logs as Node.js, Java and
Python loggers write them. Every entry here is invented."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest.applog import json_entry
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

SECRET = "Synth" + "Value9x"

NODE_STACK = (
    "Error: spawn /bin/sh ENOENT\n"
    "    at ChildProcess._handle.onexit (node:internal/child_process:286:19)\n"
    "    at node:child_process:12:3"
)

PINO = [
    {"level": 30, "time": 1796582760000, "pid": 41, "hostname": "web1", "msg": "listening"},
    {
        "level": 50,
        "time": 1796582763250,
        "pid": 41,
        "hostname": "web1",
        "msg": "spawn failed",
        "err": {"type": "Error", "message": "spawn /bin/sh ENOENT", "stack": NODE_STACK},
    },
]

BUNYAN = [
    {
        "name": "api",
        "hostname": "web2",
        "pid": 77,
        "level": 60,
        "msg": "crashed",
        "time": "2026-12-06T18:50:05.000Z",
        "v": 0,
        "err": {"name": "Error", "message": "boom", "stack": NODE_STACK},
    }
]

WINSTON = [
    {"level": "error", "message": "render failed", "timestamp": "2026-12-06T18:50:07.000Z", "stack": NODE_STACK},
    # No stack, so its language is unknown and every language's rules read it.
    {"level": "error", "message": "You have an error in your SQL syntax", "timestamp": "2026-12-06T18:50:08Z"},
]

LOGBACK = [
    {
        "@timestamp": "2026-12-06T18:46:05.456-06:00",
        "@version": "1",
        "message": "Access is denied",
        "logger_name": "org.springframework.security.web.access.ExceptionTranslationFilter",
        "thread_name": "http-nio-8080-exec-1",
        "level": "ERROR",
        "level_value": 40000,
        "stack_trace": "org.springframework.security.access.AccessDeniedException: Access is denied\n"
        "\tat org.springframework.security.access.vote.AffirmativeBased.decide(AffirmativeBased.java:73)",
    }
]

LOG4J2 = [
    {
        "instant": {"epochSecond": 1796582820, "nanoOfSecond": 1000000},
        "thread": "main",
        "level": "ERROR",
        "loggerName": "com.example.Api",
        "message": "Lookup failed",
        "thrown": {
            "name": "javax.naming.CommunicationException",
            "message": "ldap.corp.example:389",
            "extendedStackTrace": [
                {"class": "com.sun.jndi.ldap.Connection", "method": "<init>", "file": "Connection.java", "line": 252},
                {"class": "org.apache.logging.log4j.core.net.JndiManager", "method": "lookup"},
            ],
        },
    }
]

PYTHON_JSON = [
    {
        "asctime": "2026-12-06 18:48:00,100",
        "created": 1796582880.1,
        "levelname": "ERROR",
        "name": "django.security.DisallowedHost",
        "message": "Invalid HTTP_HOST header: 'evil.example'",
        "exc_info": "Traceback (most recent call last):\n"
        '  File "/srv/app/django/http/request.py", line 151, in get_host\n'
        "django.core.exceptions.DisallowedHost: Invalid HTTP_HOST header",
    }
]

STRUCTLOG = [
    {
        "event": "query failed",
        "level": "error",
        "timestamp": "2026-12-06T18:48:07.300Z",
        "exception": "Traceback (most recent call last):\n"
        "psycopg2.OperationalError: connection refused, password=SECRET",
    }
]


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("applog-json")
    logs = root / "logs"
    logs.mkdir()
    files = {
        "pino.jsonl": PINO,
        "bunyan.jsonl": BUNYAN,
        "winston.jsonl": WINSTON,
        "logback.jsonl": LOGBACK,
        "log4j2.jsonl": LOG4J2,
        "python.jsonl": PYTHON_JSON,
        "structlog.jsonl": STRUCTLOG,
    }
    for name, rows in files.items():
        body = "".join(json.dumps(row).replace("SECRET", SECRET) + "\n" for row in rows)
        (logs / name).write_text(body, encoding="utf-8")
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs], workers=0)
    case.rebuild_deduped(force=True)
    return case


def _files(store: CaseStore, product: str, words: list[str]) -> list[str]:
    raw = {
        "title": "application json sample",
        "id": "tw-test-applog-json",
        "level": "medium",
        "logsource": {"category": "application", "product": product},
        "detection": {"keywords": words, "condition": "keywords"},
    }
    rule = compile_rule(raw)
    rows = store.execute(f"SELECT src_file FROM events_deduped WHERE {rule.where_sql}", rule.params).fetchall()
    return sorted(Path(str(row[0])).name for row in rows)


def test_every_entry_is_read_with_its_language(store: CaseStore) -> None:
    rows = store.execute(
        "SELECT log_service, count(*) FROM events_deduped WHERE log_product = 'application' GROUP BY 1 ORDER BY 1"
    ).fetchall()
    assert rows == [("java", 2), ("nodejs", 4), ("python", 2), ("text", 1)]


def test_rules_match_error_details(store: CaseStore) -> None:
    assert _files(store, "nodejs", ["node:child_process"]) == ["bunyan.jsonl", "pino.jsonl", "winston.jsonl"]
    assert _files(store, "spring", ["AccessDeniedException"]) == ["logback.jsonl"]
    assert _files(store, "jvm", ["com.sun.jndi.ldap.", "org.apache.logging.log4j.core.net.JndiManager"]) == [
        "log4j2.jsonl"
    ]
    assert _files(store, "django", ["DisallowedHost"]) == ["python.jsonl"]
    assert _files(store, "python", ["OperationalError"]) == ["structlog.jsonl"]
    assert _files(store, "sql", ["You have an error in your SQL syntax"]) == ["winston.jsonl"]
    assert _files(store, "django", ["node:child_process"]) == []


def test_times_levels_and_processes(store: CaseStore) -> None:
    rows = store.execute(
        "SELECT src_file, event_time, json_extract_string(extra, '$.level'), json_extract_string(extra, '$.pid') "
        "FROM events_deduped WHERE log_product = 'application' ORDER BY event_time"
    ).fetchall()
    named = [(Path(str(row[0])).name, row[1], row[2], row[3]) for row in rows]
    assert ("logback.jsonl", datetime(2026, 12, 7, 0, 46, 5, 456000), "ERROR", None) in named
    assert ("pino.jsonl", datetime(2026, 12, 6, 18, 46), "INFO", "41") in named
    assert ("bunyan.jsonl", datetime(2026, 12, 6, 18, 50, 5), "FATAL", "77") in named
    assert ("log4j2.jsonl", datetime(2026, 12, 6, 18, 47, 0, 1000), "ERROR", None) in named
    assert ("python.jsonl", datetime(2026, 12, 6, 18, 48, 0, 100000), "ERROR", None) in named


def test_secrets_in_messages_are_masked(store: CaseStore) -> None:
    rows = store.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events_deduped").fetchall()
    assert rows
    assert not any(SECRET in str(value) for row in rows for value in row)


def test_other_records_are_not_application_entries() -> None:
    # Elastic documents, Sentinel rows and records without a time keep their own readers.
    assert json_entry({"@timestamp": "2026-12-06T18:00:00Z", "message": "x", "level": "error", "ecs": {}}) is None
    assert json_entry({"message": "x", "level": "error", "timestamp": "2026", "log": {"level": "error"}}) is None
    assert json_entry({"TimeGenerated": "2026-12-06T18:00:00Z", "level": "error", "message": "x"}) is None
    assert json_entry({"level": "error", "message": "no time"}) is None
    assert json_entry({"level": 50, "msg": "no process", "time": 1796582760000}) is None
    assert json_entry({"level": "loud", "message": "x", "timestamp": "2026-12-06T18:00:00Z"}) is None


def test_malformed_values_are_dropped() -> None:
    entry = json_entry(
        {
            "level": 50,
            "time": "not a time",
            "pid": 1,
            "msg": "x",
        }
    )
    assert entry is None
    entry = json_entry(
        {
            "loggerName": "a",
            "level": "ERROR",
            "message": "m",
            "instant": {"epochSecond": True, "nanoOfSecond": -1},
            "timeMillis": 1796582760000,
        }
    )
    assert entry is None
    entry = json_entry(
        {
            "level": 40,
            "time": 1796582760000,
            "hostname": "h",
            "pid": -5,
            "msg": "x" * 20000,
            "err": {"stack": ["frame"] * 5000},
        }
    )
    assert entry is not None
    assert "pid" not in entry
    assert isinstance(entry["message"], str) and len(entry["message"]) <= 8000
