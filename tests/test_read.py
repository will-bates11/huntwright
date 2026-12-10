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
