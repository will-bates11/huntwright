"""Community Sigma rules for application error logs (Java, Spring, Python, Django, Rails,
Node.js and database errors), run on text logs as the common loggers write them. Every
entry here is invented."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from tracewright.detect.sigma import compile_rule
from tracewright.ingest import applog
from tracewright.ingest.read import ReadError, iter_records
from tracewright.ingest.run import ingest_paths
from tracewright.store import CaseStore

SECRET = "Synth" + "Value9x"

SPRING = """\
2026-12-06 18:46:00.123  INFO 4211 --- [           main] c.e.shop.ShopApplication : Started
2026-12-06 18:46:05.456 ERROR 4211 --- [nio-8080-exec-1] o.s.s.w.a.ExceptionTranslationFilter     : Access is denied
org.springframework.security.access.AccessDeniedException: Access is denied
\tat org.springframework.security.access.vote.AffirmativeBased.decide(AffirmativeBased.java:73)
\tat org.springframework.security.web.FilterChainProxy.doFilter(FilterChainProxy.java:214)
2026-12-06T18:46:09.789-06:00 ERROR 4211 --- [nio-8080-exec-2] o.a.c.c.C.[.[.[/].[dispatcherServlet]    : Servlet failed
org.springframework.expression.ExpressionException: Expression parsing failed
\tat org.springframework.expression.spel.standard.SpelExpressionParser.doParseExpression(SpelExpressionParser.java:61)
"""

LOG4J = """\
2026-12-06 18:47:00,001 [main] ERROR com.example.Api - Lookup failed
javax.naming.CommunicationException: ldap.corp.example:389
\tat com.sun.jndi.ldap.Connection.<init>(Connection.java:252)
\tat org.apache.logging.log4j.core.net.JndiManager.lookup(JndiManager.java:172)
"""

DJANGO = """\
2026-12-06 18:48:00,100 ERROR django.security.DisallowedHost: Invalid HTTP_HOST header: 'evil.example'
Traceback (most recent call last):
  File "/srv/app/venv/lib/python3.12/site-packages/django/http/request.py", line 151, in get_host
    raise DisallowedHost(msg)
django.core.exceptions.DisallowedHost: Invalid HTTP_HOST header: 'evil.example'
[2026-12-06 18:48:05 +0000] [3121] [ERROR] Exception in worker process
ERROR 2026-12-06 18:48:07,300 log Database refused the query
django.db.utils.OperationalError: connection refused, password=SECRET
"""

RAILS = """\
I, [2026-12-06T18:49:00.123456 #3311]  INFO -- : Started POST "/login" for 203.0.113.80
F, [2026-12-06T18:49:00.200000 #3311] FATAL -- : ActionController::InvalidAuthenticityToken (Can't verify CSRF):
  actionpack (7.1.2) lib/action_controller/metal/request_forgery_protection.rb:226:in `handle_unverified_request'
"""

NODE = """\
2026-12-06T18:50:00.000Z info: listening on 8080
2026-12-06T18:50:03.250Z error: spawn failed
Error: spawn /bin/sh ENOENT
    at ChildProcess._handle.onexit (node:internal/child_process:286:19)
    at Object.<anonymous> (/srv/app/server.js:41:9)
    at node:child_process:12:3
"""

TOMCAT = """\
06-Dec-2026 18:51:00.111 SEVERE [http-nio-8080-exec-3] org.apache.velocity.runtime.RuntimeInstance.parse Template failed
org.apache.velocity.exception.ParseErrorException: Encountered "#set" at line 1, column 3
\tat org.apache.velocity.Template.process(Template.java:154)
"""

# Language unknown: no stack frames, so every language's rules read it.
PLAIN = """\
2026-12-06 18:52:00,000 ERROR db: You have an error in your SQL syntax; check the manual near ''' at line 1
2026-12-06 18:52:01,000 WARN db: retrying
"""

# A rotated file can start inside the previous entry's stack trace.
ORPHAN = """\
    at com.example.Old.run(Old.java:1)
2026-12-06 18:53:00,000 ERROR app: ProgrammingError raised
2026-12-06 18:53:01,000 INFO app: recovered
"""


@pytest.fixture(scope="module")
def store(tmp_path_factory: pytest.TempPathFactory) -> CaseStore:
    root = tmp_path_factory.mktemp("applog")
    logs = root / "logs"
    logs.mkdir()
    files = {
        "spring.log": SPRING,
        "api.log": LOG4J,
        "django.log": DJANGO.replace("SECRET", SECRET),
        "production.log": RAILS,
        "server.log": NODE,
        "catalina.log": TOMCAT,
        "db.log": PLAIN,
        "worker.log": ORPHAN,
    }
    for name, body in files.items():
        (logs / name).write_text(body, encoding="utf-8")
    case = CaseStore(root / "case.duckdb")
    ingest_paths(case, [logs], workers=0)
    case.rebuild_deduped(force=True)
    return case


def _files(store: CaseStore, product: str, words: list[str]) -> list[str]:
    raw = {
        "title": "application sample",
        "id": "tw-test-applog",
        "level": "medium",
        "logsource": {"category": "application", "product": product},
        "detection": {"keywords": words, "condition": "keywords"},
    }
    rule = compile_rule(raw)
    rows = store.execute(f"SELECT src_file FROM events_deduped WHERE {rule.where_sql}", rule.params).fetchall()
    return sorted(Path(str(row[0])).name for row in rows)


def test_entries_and_languages(store: CaseStore) -> None:
    rows = store.execute(
        "SELECT log_service, count(*) FROM events_deduped WHERE log_product = 'application' GROUP BY 1 ORDER BY 1"
    ).fetchall()
    assert rows == [("java", 7), ("nodejs", 2), ("python", 3), ("ruby", 2), ("text", 2)]


def test_framework_rules_match_their_language(store: CaseStore) -> None:
    assert _files(store, "spring", ["AccessDeniedException", "CsrfException"]) == ["spring.log"]
    assert _files(store, "spring", ["org.springframework.expression.ExpressionException"]) == ["spring.log"]
    assert _files(store, "jvm", ["com.sun.jndi.ldap.", "org.apache.logging.log4j.core.net.JndiManager"]) == ["api.log"]
    assert _files(store, "velocity", ["ParseErrorException"]) == ["catalina.log"]
    assert _files(store, "django", ["DisallowedHost", "SuspiciousOperation"]) == ["django.log"]
    # The worker log's stack frame is Java, so the Python rule leaves it alone.
    assert _files(store, "python", ["OperationalError", "ProgrammingError"]) == ["django.log"]
    assert _files(store, "ruby_on_rails", ["ActionController::InvalidAuthenticityToken"]) == ["production.log"]
    assert _files(store, "nodejs", ["node:child_process"]) == ["server.log"]
    assert _files(store, "sql", ["You have an error in your SQL syntax"]) == ["db.log"]


def test_rules_skip_other_languages(store: CaseStore) -> None:
    # The Rails token error is in a Ruby log, so a Java rule for the same word misses it.
    assert _files(store, "jvm", ["InvalidAuthenticityToken"]) == []
    assert _files(store, "django", ["AccessDeniedException"]) == []


def test_entry_fields(store: CaseStore) -> None:
    rows = store.execute(
        "SELECT event_time, event_action, json_extract_string(extra, '$.level') FROM events_deduped "
        "WHERE log_product = 'application' AND src_file LIKE '%spring.log' ORDER BY event_time"
    ).fetchall()
    assert rows == [
        (datetime(2026, 12, 6, 18, 46, 0, 123000), "info", "INFO"),
        (
            datetime(2026, 12, 6, 18, 46, 5, 456000),
            "org.springframework.security.access.AccessDeniedException",
            "ERROR",
        ),
        (
            datetime(2026, 12, 7, 0, 46, 9, 789000),
            "org.springframework.expression.ExpressionException",
            "ERROR",
        ),
    ]
    rails = store.execute(
        "SELECT event_action, json_extract_string(extra, '$.level'), json_extract_string(extra, '$.pid') "
        "FROM events_deduped WHERE src_file LIKE '%production.log' AND event_action <> 'info'"
    ).fetchone()
    assert rails == ("ActionController::InvalidAuthenticityToken", "FATAL", "3311")


def test_secrets_in_messages_are_masked(store: CaseStore) -> None:
    rows = store.execute("SELECT CAST(COLUMNS(*) AS VARCHAR) FROM events_deduped").fetchall()
    assert rows
    assert not any(SECRET in str(value) for row in rows for value in row)


def test_text_before_the_first_entry_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "worker.log"
    path.write_text(ORPHAN, encoding="utf-8")
    results = list(iter_records(path))
    assert results[0] == ReadError(1, "applog")
    assert len(results) == 3


def test_syslog_and_json_are_not_application_logs() -> None:
    assert not applog.is_application_log("2026-12-14T13:00:00+00:00 host1 sshd[812]: Accepted password for alex\n")
    assert not applog.is_application_log("Dec 14 13:00:00 host1 sudo: alex : TTY=pts/0 ; COMMAND=/bin/ls\n")
    assert not applog.is_application_log('{"level":"error","msg":"x"}\n')
    assert not applog.is_application_log("")
    assert not applog.is_application_log("notes\n2026-12-06 18:46:00,000 ERROR x: only one entry\n")


def test_long_entries_are_cut_and_odd_times_are_handled() -> None:
    joiner = applog.EntryJoiner(UTC, "java")
    joiner.add(1, "2026-12-06 18:46:00,000 ERROR x: start")
    for number in range(2, 5000):
        joiner.add(number, "\tat com.example.Loop.run(Loop.java:1)")
    done = joiner.finish()
    assert done is not None
    message = done[1][applog.APPLOG_KEY]["message"]
    assert isinstance(message, str)
    assert len(message) <= applog.MESSAGE_CHARS
    assert message.count("\n") < applog.MAX_ENTRY_LINES
    zone = timezone(timedelta(hours=-6))
    assert applog.parse_time("2026-12-06 18:46:00,123", zone) == datetime(2026, 12, 6, 18, 46, 0, 123000, tzinfo=zone)
    assert applog.parse_time("06-Dec-2026 18:46:00", UTC) == datetime(2026, 12, 6, 18, 46, tzinfo=UTC)
    assert applog.parse_time("2026-13-45 18:46:00", UTC) is None
    assert applog.parse_time("26/12/06 18:46:00", UTC) == datetime(2026, 12, 6, 18, 46, tzinfo=UTC)
    assert applog.parse_time("2026-12-06 18:46:00 +0000", UTC) == datetime(2026, 12, 6, 18, 46, tzinfo=UTC)
    # Log4j with dashes around the level (ZooKeeper) and Spark's two-digit year.
    zookeeper = applog.head("2026-12-06 18:46:00,747 - WARN  [main:QuorumPeer@1] - Cannot open channel")
    spark = applog.head("26/12/06 18:46:00 ERROR executor.Executor: Exception in task 0.0")
    assert zookeeper is not None and zookeeper.group("level") == "WARN"
    assert spark is not None and spark.group("level") == "ERROR"
    # An entry whose time cannot be read is dropped, not stored at a made-up time.
    assert applog.applog_event({"time": None, "message": "x", "level": "ERROR"}) is None
