from pathlib import Path

from tracewright.detect.run import run_detections
from tracewright.detect.sigma import RuleError, compile_rule, load_rules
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


def test_timeframe_count_and_ipv6_cidr(tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "burst.yml").write_text(
        """
title: five minute burst
id: burst-5m
detection:
  selection:
    event.action: login
  condition: selection | count() > 5
  timeframe: 5m
level: high
""",
        encoding="utf-8",
    )
    (rules / "v6.yml").write_text(
        """
title: v6 net
id: v6-net
detection:
  selection:
    source.ip|cidr: fd00::/64
  condition: selection
level: medium
""",
        encoding="utf-8",
    )
    (rules / "bad.yml").write_text(
        """
title: not a count
detection:
  selection:
    event.action: login
  timeframe: 5m
  condition: selection
level: low
""",
        encoding="utf-8",
    )
    store = CaseStore(tmp_path / "case.duckdb")
    rows = []
    for index in range(6):
        rows.append(
            (
                f"b{index}",
                f"hb{index}",
                f"2026-12-06 18:01:{index:02d}",
                "198.51.100.8",
                "ada",
                "login",
            )
        )
    for index in range(5):
        rows.append(
            (
                f"s{index}",
                f"hs{index}",
                f"2026-12-06 18:11:{index:02d}",
                "198.51.100.8",
                "bea",
                "login",
            )
        )
    for index in range(6):
        rows.append(
            (
                f"w{index}",
                f"hw{index}",
                f"2026-12-06 19:{index:02d}:00",
                "198.51.100.8",
                "cam",
                "login",
            )
        )
    rows.append(("v6", "hv6", "2026-12-06 18:20:00", "fd00::1", "ada", "read"))
    rows.append(("v6b", "hv6b", "2026-12-06 18:21:00", "fd01::1", "ada", "read"))
    rows.append(("badip", "hbad", "2026-12-06 18:22:00", "not-an-ip", "ada", "read"))
    store.con.executemany(
        """
        INSERT INTO events (event_id, content_hash, event_time, source_ip, user_name, event_action)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        rows,
    )
    report, alerts = run_detections(store, rules)
    store.close()
    burst = [alert for alert in alerts if alert.analytic_id == "sigma:burst-5m"]
    v6 = [alert for alert in alerts if alert.analytic_id == "sigma:v6-net"]
    assert len(burst) == 1
    assert burst[0].evidence_count == 6
    assert any(entity.value == "ada" for entity in burst[0].entities)
    assert len(v6) == 1
    assert any(entity.value == "fd00::1" for entity in v6[0].entities)
    assert any("timeframe requires" in item["error"] for item in report.rule_errors)


def test_timeframe_and_cidr_are_rejected_when_malformed() -> None:
    for detection, needle in (
        # count() without a timeframe now runs over the whole case, so a missing field stands in.
        ({"selection": {"event.action": "login"}, "condition": "selection | avg() > 5"}, "needs a field"),
        (
            {"selection": {"event.action": "login"}, "timeframe": "5 months", "condition": "selection | count() > 5"},
            "duration",
        ),
        ({"selection": {"source.ip|cidr": "not-a-cidr"}, "condition": "selection"}, "bad cidr"),
        ({"selection": {"source.ip|cidr": "fd00::/64"}, "timeframe": 5, "condition": "selection"}, "duration"),
    ):
        try:
            compile_rule({"title": "bad", "detection": detection})
        except RuleError as exc:
            assert needle in str(exc)
        else:
            raise AssertionError(needle)


def test_packaged_rules_compile() -> None:
    from tracewright.detect.run import packaged_rules_dir

    folder = packaged_rules_dir()
    paths = list(folder.glob("*.yml"))
    assert len(paths) >= 10
    # load_rules, not a single safe_load per file: the shipped correlation files hold a
    # base rule and its correlation as two YAML documents.
    rules, failures = load_rules(folder)
    assert failures == []
    assert len(rules) >= len(paths)
