"""The expand modifier: %name% placeholders in a rule's values, filled from the values the
tuning file lists for a site. Every value here is invented."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from tracewright.detect.run import run_detections
from tracewright.detect.sigma import RuleError, compile_rule
from tracewright.store import CaseStore
from tracewright.tuning import TuningError, parse_tuning


def _rule(detection: dict[str, object]) -> dict[str, object]:
    return {"title": "expand sample", "id": "tw-test-expand", "level": "high", "detection": detection}


def _store(tmp_path: Path) -> CaseStore:
    store = CaseStore(tmp_path / "case.duckdb")
    store.execute(
        """
        INSERT INTO events (event_id, content_hash, event_time, source_ip, user_name, event_action) VALUES
        ('1', 'h1', TIMESTAMP '2026-12-06 18:46:01', '203.0.113.9', 'svc-backup', 'read'),
        ('2', 'h2', TIMESTAMP '2026-12-06 18:46:02', '198.51.100.9', 'jordan', 'read'),
        ('3', 'h3', TIMESTAMP '2026-12-06 18:46:03', '192.0.2.44', 'adm-casey', 'read')
        """
    )
    store.rebuild_deduped(force=True)
    return store


def _ids(store: CaseStore, raw: dict[str, object], placeholders: dict[str, tuple[str, ...]]) -> list[str]:
    rule = compile_rule(raw, placeholders=placeholders)
    rows = store.execute(
        f"SELECT event_id FROM events_deduped WHERE {rule.where_sql} ORDER BY event_id", rule.params
    ).fetchall()
    return [str(row[0]) for row in rows]


def test_placeholders_fill_selections_and_filters(tmp_path: Path) -> None:
    store = _store(tmp_path)
    trusted = {"trusted_ips": ("203.0.113.9", "192.0.2.44")}
    filtered = _rule(
        {
            "selection": {"event.action": "read"},
            "filter": {"source.ip|expand": "%trusted_ips%"},
            "condition": "selection and not filter",
        }
    )
    assert _ids(store, filtered, trusted) == ["2"]
    # Placeholder values are Sigma values, and the other modifiers apply after filling.
    admins = _rule({"selection": {"user.name|startswith|expand": "%admin_prefix%-"}, "condition": "selection"})
    assert _ids(store, admins, {"admin_prefix": ("adm", "svc")}) == ["1", "3"]
    # A placeholder inside other text, and two placeholders in one value.
    joined = _rule({"selection": {"user.name|expand": "%role%-%name%"}, "condition": "selection"})
    assert _ids(store, joined, {"role": ("adm", "svc"), "name": ("casey", "backup")}) == ["1", "3"]
    store.close()


def test_all_needs_every_rule_value_not_every_placeholder_value(tmp_path: Path) -> None:
    store = _store(tmp_path)
    raw = _rule({"selection": {"user.name|contains|all|expand": ["%who%", "-"]}, "condition": "selection"})
    assert _ids(store, raw, {"who": ("casey", "backup")}) == ["1", "3"]
    store.close()


def test_placeholder_values_are_not_filled_twice(tmp_path: Path) -> None:
    store = _store(tmp_path)
    raw = _rule({"selection": {"user.name|expand": "%a%"}, "condition": "selection"})
    # The value %b% is kept as written, so it matches no user.
    assert _ids(store, raw, {"a": ("%b%",), "b": ("jordan",)}) == []
    store.close()


def test_rules_with_unset_placeholders_fail_and_say_which() -> None:
    raw = _rule({"selection": {"source.ip|expand": "%dc_ips%"}, "condition": "selection"})
    with pytest.raises(RuleError, match="placeholder %dc_ips% has no values"):
        compile_rule(raw)
    with pytest.raises(RuleError, match="expand needs a string value"):
        compile_rule(_rule({"selection": {"source.ip|expand": 7}, "condition": "selection"}), placeholders={})
    with pytest.raises(RuleError, match="cannot go with fieldref"):
        compile_rule(_rule({"selection": {"user.name|fieldref|expand": "%x%"}, "condition": "selection"}))
    many = {"a": tuple(f"a{n}" for n in range(40)), "b": tuple(f"b{n}" for n in range(40))}
    with pytest.raises(RuleError, match="too many alternatives"):
        compile_rule(_rule({"selection": {"user.name|expand": "%a%%b%"}, "condition": "selection"}), placeholders=many)


def test_detection_reads_placeholders_from_the_tuning_file(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    raw = _rule(
        {
            "selection": {"event.action": "read"},
            "filter": {"source.ip|expand": "%trusted_ips%"},
            "condition": "selection and not filter",
        }
    )
    (rules / "expand.yml").write_text(yaml.safe_dump(raw), encoding="utf-8")
    store = _store(tmp_path)
    report, _alerts = run_detections(store, rules)
    assert [error["error"] for error in report.rule_errors] == [
        "expand sample: placeholder %trusted_ips% has no values; list them under placeholders in the tuning file"
    ]
    assert report.sigma_alerts == 0
    tuning = parse_tuning({"placeholders": {"trusted_ips": ["203.0.113.9", "192.0.2.44"]}})
    report, _alerts = run_detections(store, rules, tuning)
    assert report.rule_errors == []
    assert report.sigma_alerts == 1
    store.close()


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"placeholders": ["x"]}, "placeholders must be a mapping"),
        ({"placeholders": {"bad name": ["x"]}}, "placeholders names"),
        ({"placeholders": {"dc": []}}, "at least one value"),
        ({"placeholders": {"dc": ["*"]}}, "matches every value"),
        ({"placeholders": {"dc": ["line\nbreak"]}}, "one line"),
        ({"placeholders": {"dc": [7]}}, "non-empty string"),
        ({"placeholders": {"dc": [f"h{n}" for n in range(513)]}}, "more than 512 values"),
    ],
)
def test_bad_placeholders_are_refused(data: object, message: str) -> None:
    with pytest.raises(TuningError, match=message):
        parse_tuning(data)


def test_one_placeholder_value_may_be_a_plain_string() -> None:
    tuning = parse_tuning({"placeholders": {"dc": "dc01.corp.example", "ips": ["192.0.2.1", "192.0.2.1"]}})
    assert tuning.placeholders == {"dc": ("dc01.corp.example",), "ips": ("192.0.2.1",)}
