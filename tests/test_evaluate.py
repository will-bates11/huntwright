"""Scoring a case against a label file."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from huntwright.demo import run_demo
from huntwright.evaluate import load_labels, score_case
from huntwright.store import CaseStore


@pytest.fixture(scope="module")
def demo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return run_demo(tmp_path_factory.mktemp("eval")).case_path


def _labels(tmp_path: Path, body: object) -> Path:
    path = tmp_path / "labels.json"
    path.write_text(json.dumps(body), encoding="utf-8")
    return path


def _score(demo: Path, tmp_path: Path, steps: list[dict], **extra: object) -> dict:
    with CaseStore(demo) as store:
        return score_case(store, _labels(tmp_path, {"schema": "huntwright.eval.v1", "steps": steps, **extra}))


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ([], "schema must be"),
        ({"schema": "other"}, "schema must be"),
        ({"schema": "huntwright.eval.v1", "steps": {}}, "steps must be a list"),
        ({"schema": "huntwright.eval.v1", "steps": ["T1110"]}, "each step must be an object"),
        ({"schema": "huntwright.eval.v1", "steps": [{"entities": "ada"}]}, "entities must be a list"),
    ],
)
def test_a_malformed_label_file_is_refused(tmp_path: Path, body: object, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        load_labels(_labels(tmp_path, body))


def test_labels_are_read_leniently_inside_a_step(tmp_path: Path) -> None:
    steps, exhaustive = load_labels(
        _labels(
            tmp_path,
            {
                "schema": "huntwright.eval.v1",
                "exhaustive": True,
                "steps": [{"technique": "t1110", "tactic": "Credential-Access", "entities": [{"value": "x"}, "junk"]}],
            },
        )
    )
    assert exhaustive
    assert (steps[0].technique, steps[0].tactic, steps[0].entities) == (
        "T1110",
        "credential-access",
        [{"type": "", "value": "x"}],
    )


def test_steps_match_by_technique_tactic_time_and_entity(demo: Path, tmp_path: Path) -> None:
    spray_time = "2026-11-05T02:00:00Z"
    score = _score(
        demo,
        tmp_path,
        [
            # A parent technique matches its sub-technique, inside the time slack.
            {
                "id": "spray",
                "technique": "T1110",
                "start": spray_time,
                "entities": [{"type": "ip", "value": "203.0.113.50"}],
            },
            # Right technique, wrong day.
            {"id": "late", "technique": "T1110", "start": "2026-12-01T00:00:00Z", "end": "2026-12-01T01:00:00Z"},
            # Right technique and time, but an entity no alert has.
            {
                "id": "stranger",
                "technique": "T1110",
                "start": spray_time,
                "entities": [{"type": "ip", "value": "192.0.2.250"}],
            },
            # A step with only a tactic matches on the tactic.
            {"id": "by-tactic", "tactic": "privilege-escalation"},
            {"id": "no-such-tactic", "tactic": "impact"},
            {"id": "no-such-technique", "technique": "T9999"},
            # Entities that are all empty count for nothing.
            {"id": "blank", "technique": "T1110", "entities": [{"type": "ip", "value": ""}]},
        ],
    )
    assert {item["step"] for item in score["matched"]} == {"spray", "stranger", "by-tactic", "blank"}
    assert score["missed"] == ["late", "no-such-tactic", "no-such-technique"]
    assert score["technique_recall"] == pytest.approx(4 / 7)
    # Three steps name entities; only the first is found on an alert.
    assert (score["entity_steps"], score["entity_recall"]) == (3, pytest.approx(1 / 3))
    assert score["precision"] is None and not score["exhaustive"]
    assert 0 < score["chain_order_score"] <= 1


def test_precision_is_given_only_for_an_exhaustive_label_file(demo: Path, tmp_path: Path) -> None:
    score = _score(demo, tmp_path, [{"id": "spray", "technique": "T1110.003"}], exhaustive=True)
    assert score["precision"] == pytest.approx(1 / score["alerts"])
    assert score["chain_order_score"] is None
    empty = _score(demo, tmp_path, [])
    assert empty["technique_recall"] is None and empty["entity_recall"] is None and empty["missed"] == []
