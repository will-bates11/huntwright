import gzip
import json
import os
from pathlib import Path

import pytest

from huntwright.ingest import read
from huntwright.ingest.read import ReadError, iter_records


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


def _items(path: Path) -> list[object]:
    return [(item.line_no, item.error) if isinstance(item, ReadError) else item for item in iter_records(path)]


def test_a_file_that_cannot_be_opened_is_one_error(tmp_path: Path) -> None:
    assert _items(tmp_path / "gone.jsonl") == [(1, "FileNotFoundError")]
    for name in ("bad.jsonl.gz", "bad.tsv.gz"):
        (tmp_path / name).write_bytes(b"not gzip at all")
        assert _items(tmp_path / name) == [(1, "BadGzipFile")]


@pytest.mark.parametrize(("name", "line"), [("cut.jsonl.gz", b'{"a":1}\n'), ("cut.tsv.gz", b"1\t2\n")])
def test_a_gzip_cut_off_part_way_keeps_what_came_before(tmp_path: Path, name: str, line: bytes) -> None:
    # Bytes that do not compress, so the cut falls well inside the stream.
    head = b"a\tb\n" if name.endswith(".tsv.gz") else b""
    whole = gzip.compress(head + line * 400 + os.urandom(200_000) + b"\n" + line * 400)
    (tmp_path / name).write_bytes(whole[: len(whole) // 2])
    items = _items(tmp_path / name)
    kept = [item for item in items if isinstance(item[1], dict)]
    assert len(kept) >= 400
    assert items[-1][1] == "EOFError" and items[-1][0] > kept[-1][0]


def test_lines_are_skipped_or_reported_by_what_they_hold(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_bytes(b'\xef\xbb\xbf{"a":1}\n# a comment\n\n{}\n[1]\n"text"\n')
    # The empty object is handed on; the normalizer counts it as a record with nothing in it.
    assert _items(path) == [(1, {"a": 1}), (4, {}), (5, "non_object"), (6, "non_object")]


def test_a_line_over_the_size_limit_is_dropped_and_the_next_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(read, "MAX_RECORD_BYTES", 100)
    data = b'{"a":1}\n{"pad":"' + b"x" * 300 + b'"}\n{"a":2}\n{"pad":"' + b"y" * 300
    chunks = [data[index : index + 40] for index in range(0, len(data), 40)]
    found = [(i.line_no, i.error) if isinstance(i, ReadError) else i for i in read._iter_lines(iter(chunks))]
    assert found == [(1, {"a": 1}), (2, "line_too_large"), (3, {"a": 2}), (4, "line_too_large")]
    tail = [b'{"a":1}\n{"pad":"' + b"y" * 150]
    found = [(i.line_no, i.error) if isinstance(i, ReadError) else i for i in read._iter_lines(iter(tail))]
    assert found == [(1, {"a": 1}), (2, "line_too_large")]


def test_json_documents_with_scalars_bad_items_and_cut_off_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def read_text(text: str) -> list[object]:
        path = tmp_path / "doc.json"
        path.write_text(text, encoding="utf-8")
        return _items(path)

    # Numbers, booleans and nulls are passed over; a string is reported.
    assert read_text('[1, "text", {"a":1}, true, "more", {"a":2}, null]') == [
        (1, "non_object"),
        (2, {"a": 1}),
        (3, "non_object"),
        (4, {"a": 2}),
    ]
    assert read_text('[{"a":1}, {"a": tru}, {"a":2}]') == [(1, {"a": 1}), (2, "json"), (3, {"a": 2})]
    assert read_text('[{"a":1}, {"a":') == [(1, {"a": 1}), (2, "truncated")]
    assert read_text('{"records": [{"a":1}, {"a":') == [(1, {"a": 1}), (2, "truncated")]
    assert read_text('{"a": 1, "b": {"c": 2}}') == [(1, {"a": 1, "b": {"c": 2}})]
    monkeypatch.setattr(read, "MAX_RECORD_BYTES", 100)
    # One oversized item ends the document: what follows it cannot be told apart from its inside.
    assert read_text('[{"a":1}, {"pad":"' + "x" * 300 + '"}, {"a":2}]') == [(1, {"a": 1}), (2, "too_large")]


def test_tsv_rows_that_lost_most_of_their_columns_are_reported(tmp_path: Path) -> None:
    path = tmp_path / "rows.tsv"
    path.write_bytes(b"a\tb\tc\td\n1\t2\t3\t4\n1\n\n1\t2\t\t\n")
    assert _items(path) == [(2, {"a": "1", "b": "2", "c": "3", "d": "4"}), (3, "truncated"), (4, {"a": "1", "b": "2"})]
