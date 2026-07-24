from __future__ import annotations

from pathlib import Path

from app.benchmark.runner import append_jsonl, read_jsonl


def test_jsonl_recovers_interrupted_final_line_and_rewrites_atomically(tmp_path: Path) -> None:
    path = tmp_path / "runs.jsonl"
    path.write_text('{"ok":1}\n{"interrupted"')
    assert read_jsonl(path) == [{"ok": 1}]
    append_jsonl(path, {"ok": 2})
    assert read_jsonl(path) == [{"ok": 1}, {"ok": 2}]
