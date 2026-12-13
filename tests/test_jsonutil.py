"""Hostile JSON must be rejected as malformed, never crash ingest or reach the store."""

from __future__ import annotations

from pathlib import Path

import pytest

from tracewright.ingest.read import ReadError, iter_records
from tracewright.jsonutil import dumps, loads


def test_loads_parses_valid_json() -> None:
    assert loads(b'{"a": [1, 2.5, "x"], "b": null}') == {"a": [1, 2.5, "x"], "b": None}


@pytest.mark.parametrize(
    "text",
    [
        '{"v": NaN}',
        '{"v": Infinity}',
        '{"v": -Infinity}',
        '{"v": 1e999}',
        "[" * 200_000 + "]" * 200_000,
        '{"v": ' + "9" * 5000 + "}",
        '{"v": 1',
    ],
)
def test_loads_rejects_hostile_input_as_value_error(text: str) -> None:
    with pytest.raises(ValueError):
        loads(text)


def test_loads_rejects_invalid_utf8() -> None:
    with pytest.raises(ValueError):
        loads(b'{"v": "\xff\xfe"}')


def test_dumps_is_compact_and_refuses_nan() -> None:
    assert dumps({"k": "café", "n": [1, 2]}) == '{"k":"café","n":[1,2]}'
    with pytest.raises(ValueError):
        dumps({"n": float("nan")})


def test_reader_counts_hostile_lines_and_continues(tmp_path: Path) -> None:
    path = tmp_path / "records.jsonl"
    lines = [
        '{"TimeGenerated": "2026-12-07T00:00:00Z", "n": 1}',
        "[" * 200_000 + "]" * 200_000,
        '{"v": NaN}',
        '{"TimeGenerated": "2026-12-07T00:00:01Z", "n": 2}',
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    items = list(iter_records(path))
    records = [item for item in items if not isinstance(item, ReadError)]
    errors = [item for item in items if isinstance(item, ReadError)]
    assert [record[1]["n"] for record in records] == [1, 2]
    assert len(errors) == 2
