from pathlib import Path

import yaml

from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.store import CaseStore


def test_condition_and_not() -> None:
    rule = compile_rule(
        {
            "title": "sample",
            "logsource": {"product": "entra", "service": "auditlogs"},
            "detection": {
                "selection": {"event.action|contains": "Add member"},
                "filter": {"user.name": "break-glass"},
                "condition": "selection and not filter",
            },
            "level": "high",
            "tags": ["attack.persistence", "attack.t1098.003"],
        }
    )
    assert rule.techniques == ["T1098.003"]
    assert rule.tactics == ["persistence"]
    assert "NOT" in rule.where_sql
    assert "log_product" in rule.where_sql


def test_unknown_field_and_injection_rejected() -> None:
    try:
        compile_rule(
            {
                "title": "bad",
                "detection": {
                    "selection": {"event.action; drop table events": "x"},
                    "condition": "selection",
                },
            }
        )
    except RuleError as exc:
        assert "unknown field" in str(exc)
    else:
        raise AssertionError("expected RuleError")


def test_cidr_and_keywords_match(tmp_path: Path) -> None:
    rule = compile_rule(
        {
            "title": "net",
            "detection": {
                "selection": {"source.ip|cidr": "203.0.113.0/24"},
                "words": ["needle"],
                "condition": "selection and words",
            },
        }
    )
    store = CaseStore(tmp_path / "case.duckdb")
    store.execute(
        """
        INSERT INTO events (
            event_id, content_hash, event_time, source_ip, message, event_action
        ) VALUES
        ('1', 'h1', TIMESTAMP '2026-12-06 18:46:01', '203.0.113.9', 'needle here', 'read'),
        ('2', 'h2', TIMESTAMP '2026-12-06 18:46:02', '198.51.100.9', 'needle here', 'read')
        """
    )
    # The insert above omits later columns. Use a full row via the table default nulls.
    store.rebuild_deduped(force=True)
    rows = store.execute(
        f"SELECT event_id FROM events_deduped WHERE {rule.where_sql}",
        rule.params,
    ).fetchall()
    store.close()
    assert [row[0] for row in rows] == ["1"]


def test_packaged_rules_compile() -> None:
    from tracewright.detect.run import packaged_rules_dir

    folder = packaged_rules_dir()
    paths = list(folder.glob("*.yml"))
    assert len(paths) >= 10
    for path in paths:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        compile_rule(raw, source=str(path))
