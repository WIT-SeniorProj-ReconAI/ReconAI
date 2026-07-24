from __future__ import annotations

import json
import math
from pathlib import Path

import pytest

from app.analysis.schema import AnalysisReport, AnalyzeResponse
from app.benchmark import runner
from app.benchmark.runner import read_jsonl, run_benchmark


def catalog(*ids: str):
    return {
        "data": [
            {"id": model, "pricing": {"prompt": "0.000001", "completion": "0.000002"}}
            for model in ids
        ]
    }


@pytest.mark.asyncio
async def test_runner_is_sequential_resumable_and_atomic(tmp_path: Path) -> None:
    active = 0
    calls = 0

    async def analyzer(host, findings, model, lookup, **kwargs):
        nonlocal active, calls
        assert callable(kwargs["cve_verify"])
        assert kwargs["cve_search"] is None
        assert kwargs["max_tokens"] == 4000
        active += 1
        assert active == 1
        calls += 1
        active -= 1
        return AnalyzeResponse(
            model=model,
            latency_ms=5,
            usage={"prompt_tokens": 2, "completion_tokens": 3, "cost": 0.01},
            cost_usd=0.01,
            report=AnalysisReport(summary="ok", overall_risk="info"),
        )

    state = await run_benchmark(
        tmp_path,
        models=["test/model"],
        repeats=1,
        budget_usd=2,
        reserve_usd=0.1,
        seed=7,
        analyzer=analyzer,
        catalog_snapshot=catalog("test/model"),
    )
    assert calls == 6  # one smoke plus five measured scenarios
    assert state.spent_usd == pytest.approx(0.06)
    assert len(read_jsonl(tmp_path / "runs.jsonl")) == 6
    assert len(read_jsonl(tmp_path / "scores.jsonl")) == 6

    await run_benchmark(
        tmp_path,
        models=["test/model"],
        repeats=1,
        budget_usd=2,
        reserve_usd=0.1,
        seed=7,
        analyzer=analyzer,
        catalog_snapshot=catalog("test/model"),
    )
    assert calls == 6
    assert json.loads((tmp_path / "run-metadata.json").read_text())["seed"] == 7


@pytest.mark.asyncio
async def test_partial_resume_rejects_any_fixture_suite_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = 0

    async def analyzer(host, findings, model, lookup, **kwargs):
        nonlocal calls
        calls += 1
        return AnalyzeResponse(
            model=model,
            latency_ms=1,
            cost_usd=0.01,
            usage={"cost": 0.01},
            report=AnalysisReport(summary="ok"),
        )

    await run_benchmark(
        tmp_path,
        models=["test/model"],
        repeats=1,
        phase="smoke",
        analyzer=analyzer,
        catalog_snapshot=catalog("test/model"),
    )
    changed = [
        (scenario, "0" * 64 if scenario.id == "deprecated-tls" else digest)
        for scenario, digest in runner.load_scenarios()
    ]
    monkeypatch.setattr(runner, "load_scenarios", lambda: changed)

    with pytest.raises(ValueError, match="fixture suite changed"):
        await run_benchmark(
            tmp_path,
            models=["test/model"],
            repeats=1,
            phase="measured",
            analyzer=analyzer,
            catalog_snapshot=catalog("test/model"),
        )
    assert calls == 1


@pytest.mark.asyncio
async def test_runner_budget_preflight_and_missing_cost_fail_closed(tmp_path: Path) -> None:
    calls = 0

    async def costly(host, findings, model, lookup, **kwargs):
        nonlocal calls
        calls += 1
        return AnalyzeResponse(
            model=model,
            latency_ms=1,
            cost_usd=0.1,
            usage={"cost": 0.1},
            report=AnalysisReport(summary="ok"),
        )

    state = await run_benchmark(
        tmp_path / "cap",
        models=["test/model"],
        repeats=1,
        budget_usd=0.15,
        reserve_usd=0.1,
        analyzer=costly,
        catalog_snapshot=catalog("test/model"),
    )
    assert calls == 1
    assert state.stopped and "reserve" in state.reason
    assert read_jsonl(tmp_path / "cap" / "budget-events.jsonl")[-1]["event"] == "stop"

    async def no_cost(host, findings, model, lookup, **kwargs):
        return AnalyzeResponse(model=model, latency_ms=1, report=AnalysisReport(summary="ok"))

    missing = await run_benchmark(
        tmp_path / "missing",
        models=["test/model"],
        repeats=1,
        budget_usd=1,
        reserve_usd=0.1,
        analyzer=no_cost,
        catalog_snapshot=catalog("test/model"),
    )
    assert missing.stopped and "cost" in missing.reason
    assert read_jsonl(tmp_path / "missing" / "runs.jsonl")[0]["status"] == "failed"

    with pytest.raises(ValueError, match="refusing further paid calls"):
        await run_benchmark(
            tmp_path / "missing",
            models=["test/model", "test/other"],
            repeats=1,
            budget_usd=1,
            reserve_usd=0.1,
            analyzer=no_cost,
            catalog_snapshot=catalog("test/model", "test/other"),
        )


@pytest.mark.asyncio
async def test_unavailable_catalog_model_is_skipped_without_call(tmp_path: Path) -> None:
    async def forbidden(*args, **kwargs):
        raise AssertionError("unavailable model must not be called")

    state = await run_benchmark(
        tmp_path,
        models=["gone/model"],
        repeats=1,
        budget_usd=1,
        analyzer=forbidden,
        catalog_snapshot=catalog("other/model"),
    )
    records = read_jsonl(tmp_path / "runs.jsonl")
    assert not state.stopped
    assert len(records) == 1
    assert records[0]["status"] == "skipped" and "unavailable" in records[0]["reason"]

    calls = 0

    async def recovered(host, findings, model, lookup, **kwargs):
        nonlocal calls
        calls += 1
        return AnalyzeResponse(
            model=model,
            latency_ms=1,
            cost_usd=0.01,
            usage={"cost": 0.01},
            report=AnalysisReport(summary="ok"),
        )

    await run_benchmark(
        tmp_path,
        models=["gone/model"],
        repeats=1,
        budget_usd=1,
        reserve_usd=0.1,
        analyzer=recovered,
        catalog_snapshot=catalog("gone/model"),
    )
    assert calls == 6


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", [math.nan, math.inf, -math.inf, -1.0])
async def test_runner_rejects_invalid_budget_inputs(tmp_path: Path, bad: float) -> None:
    with pytest.raises(ValueError):
        await run_benchmark(tmp_path / "budget", budget_usd=bad, catalog_snapshot=catalog())
    with pytest.raises(ValueError):
        await run_benchmark(tmp_path / "reserve", reserve_usd=bad, catalog_snapshot=catalog())


@pytest.mark.asyncio
async def test_invalid_provider_cost_fails_closed_after_one_call(tmp_path: Path) -> None:
    calls = 0

    async def invalid_cost(host, findings, model, lookup, **kwargs):
        nonlocal calls
        calls += 1
        return AnalyzeResponse(model=model, latency_ms=1, cost_usd=math.nan)

    state = await run_benchmark(
        tmp_path,
        models=["test/model"],
        repeats=1,
        budget_usd=2,
        reserve_usd=0.1,
        analyzer=invalid_cost,
        catalog_snapshot=catalog("test/model"),
    )
    assert calls == 1
    assert state.stopped and "invalid cost" in state.reason


@pytest.mark.asyncio
async def test_failed_smoke_gates_measured_calls(tmp_path: Path) -> None:
    calls = 0

    async def incompatible(host, findings, model, lookup, **kwargs):
        nonlocal calls
        calls += 1
        return AnalyzeResponse(
            model=model,
            latency_ms=1,
            cost_usd=0.01,
            usage={"cost": 0.01},
            error="incompatible output",
        )

    await run_benchmark(
        tmp_path,
        models=["test/model"],
        repeats=1,
        budget_usd=2,
        reserve_usd=0.1,
        analyzer=incompatible,
        catalog_snapshot=catalog("test/model"),
    )
    assert calls == 1
