import gzip
import json
from pathlib import Path

from tracewright.ingest.read import ReadError, iter_records


def _values(path: Path) -> tuple[list[dict], list[ReadError]]:
    records = []
    errors = []
    for item in iter_records(path):
        if isinstance(item, ReadError):
            errors.append(item)
        else:
            records.append(item[1])
    return records, errors


def test_jsonl_gz_skips_malformed_line(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl.gz"
    payload = b'{"TimeGenerated":"2026-12-06T18:46:01Z","a":1}\n{not json\n{"a":2}\n'
    with gzip.open(path, "wb") as handle:
        handle.write(payload)
    records, errors = _values(path)
    assert [item["a"] for item in records] == [1, 2]
    assert len(errors) == 1
    assert errors[0].error == "json"


def test_json_array_and_records_wrapper(tmp_path: Path) -> None:
    array_path = tmp_path / "array.json"
    array_path.write_text('[{"a": 1, "note": "brace } in text"}, {"a": 2}]', encoding="utf-8")
    records, errors = _values(array_path)
    assert [item["a"] for item in records] == [1, 2]
    assert errors == []

    wrapper = tmp_path / "wrapper.json.gz"
    body = json.dumps({"records": [{"a": 3}, {"a": 4}]}).encode()
    with gzip.open(wrapper, "wb") as handle:
        handle.write(body)
    records, errors = _values(wrapper)
    assert [item["a"] for item in records] == [3, 4]
    assert errors == []


def test_ndjson_with_embedded_braces(tmp_path: Path) -> None:
    path = tmp_path / "logs.ndjson"
    path.write_text('{"message":"a}b"}\n{"message":"c"}\n', encoding="utf-8")
    records, errors = _values(path)
    assert [item["message"] for item in records] == ["a}b", "c"]
    assert errors == []


def _trail(start: int, count: int) -> dict[str, object]:
    # Padding makes one file longer than the 64 KiB the reader looks at to pick a format.
    return {"Records": [{"eventName": "GetObject", "n": start + i, "pad": "x" * 400} for i in range(count)]}


def test_joined_cloudtrail_files_are_read_whole(tmp_path: Path) -> None:
    # Joining CloudTrail log files (zcat *.json.gz > trail.json) puts one Records object
    # per line. Only the first file used to be read, and nothing said the rest was lost.
    first = json.dumps(_trail(0, 200))
    assert len(first) > 64 * 1024
    second = json.dumps(_trail(200, 3))
    # Keys after a records list are skipped, braces in their strings included.
    tail = dict(_trail(203, 1), Next={"note": "a } and a ] in text", "list": [1, {"x": "]"}]})
    for name in ("trail.json", "trail.json.gz", "trail.jsonl"):
        path = tmp_path / name
        third = json.dumps(tail) if name != "trail.jsonl" else json.dumps(_trail(203, 1))
        body = (first + "\n" + second + "\n" + third + "\n").encode()
        if name.endswith(".gz"):
            with gzip.open(path, "wb") as handle:
                handle.write(body)
        else:
            path.write_bytes(body)
        records, errors = _values(path)
        assert [item["n"] for item in records] == list(range(204)), name
        assert errors == [], name


def test_jsonl_lines_unwrap_only_a_lone_records_list(tmp_path: Path) -> None:
    path = tmp_path / "mixed.jsonl"
    lines = [
        {"records": [{"a": 1}, {"a": 2}]},
        {"records": [{"a": 3}], "a": 4},
        {"Records": "not a list", "a": 5},
        {"Records": []},
        {"Records": [{"a": 6}, 7]},
    ]
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    records, errors = _values(path)
    assert [item["a"] for item in records] == [1, 2, 4, 5, 6]
    assert [(error.line_no, error.error) for error in errors] == [(5, "non_object")]


def test_a_cut_off_second_document_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "trail.json"
    path.write_text(json.dumps(_trail(0, 200)) + '\n{"Records": [{"n": 200}, {"n": 201', encoding="utf-8")
    records, errors = _values(path)
    assert [item["n"] for item in records] == list(range(201))
    assert [error.error for error in errors] == ["truncated"]
