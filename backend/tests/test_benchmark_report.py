from __future__ import annotations

import hashlib
import json
from pathlib import Path

from app.benchmark.report import _summaries, generate_report
from app.benchmark.runner import append_jsonl


def test_report_is_standalone_portable_and_does_not_leak_secret(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", "DO_NOT_LEAK_TEST_SECRET")
    run = {
        "schema_version": "1",
        "scorer_version": "1",
        "run_id": "r1",
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "git_sha": "abc",
        "fixture_sha256": "f",
        "prompt_sha256": "p",
        "model": "vendor/model",
        "scenario_id": "clean-minimal",
        "phase": "smoke",
        "repeat": -1,
        "seed": 1,
        "lookup_mode": "disabled",
        "status": "completed",
        "reason": None,
        "reserve_usd": 1,
        "response": {
            "model": "vendor/model",
            "latency_ms": 10,
            "usage": {"prompt_tokens": 5, "completion_tokens": 3, "cost": 0.001},
            "cost_usd": 0.001,
            "report": {
                "summary": "safe </script> text",
                "overall_risk": "info",
                "findings": [],
                "attack_chains": [],
            },
            "cve_checks": [],
            "cve_queries": [],
            "error": None,
            "raw": None,
        },
    }
    score = {
        "schema_version": "1",
        "scorer_version": "1",
        "run_id": "r1",
        "model": "vendor/model",
        "scenario_id": "clean-minimal",
        "total": 100,
        "components": {
            "schema_reliability": 20,
            "issue_coverage": 25,
            "severity": 15,
            "grounding": 15,
            "cve_correctness": 10,
            "remediation": 10,
            "attack_chain": 5,
        },
        "explanations": [],
    }
    append_jsonl(tmp_path / "runs.jsonl", run)
    append_jsonl(tmp_path / "scores.jsonl", score)

    paths = generate_report(tmp_path)
    html = paths["html"].read_text()
    assert "DO_NOT_LEAK_TEST_SECRET" not in html
    assert '<script src="http' not in html and "https://cdn" not in html
    assert "Quality versus cost Pareto chart" in html
    assert "Latency distribution" in html and "Quality dimensions" in html
    assert "Scenario performance" in html and "Recorded outputs" in html
    assert "safe &lt;/script&gt; text" in html and "safe </script> text" not in html
    assert paths["summary_csv"].exists() and paths["review_csv"].exists()
    assert json.loads(paths["summary_json"].read_text())["models"][0]["mean_score"] is None
    review_header = paths["review_csv"].read_text().splitlines()[0]
    assert "blind_id" in review_header and "model" not in review_header
    assert "Content-Security-Policy" in html
    assert "No export warnings" in paths["warnings"].read_text()
    assert "generated in Python with Matplotlib" in paths["exports"].read_text()
    assert paths["chart_pareto_svg"].exists() and paths["chart_pareto_png"].exists()
    assert (tmp_path / "charts" / "heatmap.svg").exists()
    manifest = json.loads(paths["manifest"].read_text())
    assert manifest["report.html"] == hashlib.sha256(paths["html"].read_bytes()).hexdigest()
    assert (
        manifest["charts/heatmap.svg"]
        == hashlib.sha256((tmp_path / "charts" / "heatmap.svg").read_bytes()).hexdigest()
    )


def test_summary_excludes_smoke_quality_but_includes_failed_call_cost() -> None:
    runs = [
        {
            "run_id": "smoke",
            "model": "vendor/model",
            "phase": "smoke",
            "status": "completed",
            "response": {"cost_usd": 1.0, "latency_ms": 10, "usage": {}},
        },
        {
            "run_id": "measured",
            "model": "vendor/model",
            "phase": "measured",
            "status": "failed",
            "response": {"cost_usd": 2.0, "latency_ms": 20, "usage": {}},
        },
    ]
    components = {
        "schema_reliability": 0,
        "issue_coverage": 0,
        "severity": 0,
        "grounding": 0,
        "cve_correctness": 0,
        "remediation": 0,
        "attack_chain": 0,
    }
    scores = [
        {"run_id": "smoke", "total": 100, "components": components},
        {"run_id": "measured", "total": 0, "components": components},
    ]
    summary = _summaries(runs, scores)[0]
    assert summary["mean_score"] == 0
    assert summary["total_cost_usd"] == 3
