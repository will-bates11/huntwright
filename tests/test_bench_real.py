from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bench_real", ROOT / "scripts" / "bench_real.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["bench_real"] = module
    spec.loader.exec_module(module)
    return module


bench = _load()


def _entry(path: str = "T1000/sample/a.log", body: bytes = b"x", **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "path": path,
        "sha256": hashlib.sha256(body).hexdigest(),
        "bytes": len(body),
        "expect": ["TW-X-001"],
    }
    entry.update(extra)
    return entry


def _manifest(tmp_path: Path, entries: list[dict[str, Any]]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"recordings": entries}), encoding="utf-8")
    return path


def test_shipped_manifest_is_valid() -> None:
    recordings = bench.load_manifest(bench.MANIFEST)
    assert len(recordings) == 53
    assert sum(1 for r in recordings if r.known_miss) == 6
    # A quiet recording must say why it is quiet.
    assert all(r.note for r in recordings if not r.expect)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"path": "../etc/passwd"}, "bad path"),
        ({"path": "T1000/../../x.log"}, "bad path"),
        ({"path": "/abs/x.log"}, "bad path"),
        ({"path": "single.log"}, "bad path"),
        ({"sha256": "abc"}, "bad sha256"),
        ({"bytes": 0}, "bad size"),
        ({"bytes": True}, "bad size"),
        ({"expect": "TW-X-001"}, "bad expect"),
        ({"expect": ["bad name; drop"]}, "bad expect"),
        ({"known_miss": True}, "known miss but expects"),
    ],
)
def test_bad_manifest_entries_are_refused(tmp_path: Path, change: dict[str, Any], message: str) -> None:
    entry = _entry()
    entry.update(change)
    with pytest.raises(bench.BenchError, match=message):
        bench.load_manifest(_manifest(tmp_path, [entry]))


def test_duplicate_and_empty_manifests_are_refused(tmp_path: Path) -> None:
    with pytest.raises(bench.BenchError, match="twice"):
        bench.load_manifest(_manifest(tmp_path, [_entry(), _entry()]))
    with pytest.raises(bench.BenchError, match="no recordings"):
        bench.load_manifest(_manifest(tmp_path, []))
    (tmp_path / "broken.json").write_text("{", encoding="utf-8")
    with pytest.raises(bench.BenchError, match="cannot read"):
        bench.load_manifest(tmp_path / "broken.json")


def test_judge_outcomes() -> None:
    expect = bench.Recording("a/b/c.log", "0" * 64, 1, ("TW-A", "TW-B"))
    assert bench.judge(expect, {"TW-A": 1, "TW-B": 2}).status == "caught"
    outcome = bench.judge(expect, {"TW-A": 1})
    assert outcome.status == "regressed" and outcome.missing == ["TW-B"]
    quiet = bench.Recording("a/b/c.log", "0" * 64, 1, ())
    assert bench.judge(quiet, {}).status == "quiet"
    assert bench.judge(quiet, {"TW-A": 1}).status == "false alarm"
    miss = bench.Recording("a/b/c.log", "0" * 64, 1, (), known_miss=True)
    assert bench.judge(miss, {}).status == "known miss"
    assert bench.judge(miss, {"TW-A": 1}).status == "improved"


def test_verify_refuses_missing_and_changed_files(tmp_path: Path) -> None:
    recording = bench.load_manifest(_manifest(tmp_path, [_entry(body=b"pinned")]))[0]
    with pytest.raises(bench.BenchError, match="missing"):
        bench.verify(recording, tmp_path / "data")
    target = tmp_path / "data" / recording.path
    target.parent.mkdir(parents=True)
    target.write_bytes(b"change")
    with pytest.raises(bench.BenchError, match="pinned SHA-256"):
        bench.verify(recording, tmp_path / "data")
    target.write_bytes(b"pinned")
    assert bench.verify(recording, tmp_path / "data") == target


class _Response(io.BytesIO):
    def __enter__(self) -> _Response:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def test_fetch_checks_the_hash_and_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recording = bench.load_manifest(_manifest(tmp_path, [_entry(body=b"pinned")]))[0]
    requested: list[str] = []

    def fake_urlopen(request: Any, timeout: float) -> _Response:
        requested.append(request.full_url)
        return _Response(served)

    monkeypatch.setattr(bench.urllib.request, "urlopen", fake_urlopen)
    served = b"tampered"
    with pytest.raises(bench.BenchError, match="different hash"):
        bench.fetch(recording, tmp_path / "data")
    assert not (tmp_path / "data" / recording.path).exists()
    served = b"pinned"
    path = bench.fetch(recording, tmp_path / "data")
    assert path.read_bytes() == b"pinned"
    assert requested == [bench.URL_BASE + recording.path] * 2
    assert bench.URL_BASE.startswith("https://media.githubusercontent.com/")
    # A file already in place with the right hash is not fetched again.
    bench.fetch(recording, tmp_path / "data")
    assert len(requested) == 2


def test_run_end_to_end_on_a_quiet_file(tmp_path: Path) -> None:
    line = {
        "TimeGenerated": "2026-12-08T09:00:00Z",
        "UserPrincipalName": "alex@example.com",
        "ResultType": "0",
        "IPAddress": "198.51.100.7",
        "AppDisplayName": "Office 365",
    }
    body = (json.dumps(line) + "\n").encode()
    data = tmp_path / "data"
    target = data / "T1000" / "sample" / "SigninLogs.jsonl"
    target.parent.mkdir(parents=True)
    target.write_bytes(body)
    entries = [_entry("T1000/sample/SigninLogs.jsonl", body, expect=[], note="routine sign-in")]
    outcomes = bench.run(bench.load_manifest(_manifest(tmp_path, entries)), data)
    assert [o.status for o in outcomes] == ["quiet"]
    assert bench.main(["--manifest", str(_manifest(tmp_path, entries)), "--data", str(data)]) == 0
    entries[0]["expect"] = ["TW-NEVER-001"]
    assert bench.main(["--manifest", str(_manifest(tmp_path, entries)), "--data", str(data)]) == 1
    assert bench.main(["--manifest", str(_manifest(tmp_path, entries)), "--data", str(tmp_path / "none")]) == 2
