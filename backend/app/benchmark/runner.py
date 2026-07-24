"""Sequential, budget-capped, resumable live benchmark runner."""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import subprocess
import tempfile
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx

from app.analysis.agent import MAX_ROUNDS
from app.analysis.catalog import MODEL_OPTIONS
from app.analysis.prompt import build_system_prompt, build_user_prompt
from app.analysis.schema import AnalyzeResponse
from app.analysis.service import analyze_findings
from app.benchmark import SCHEMA_VERSION, SCORER_VERSION
from app.benchmark.scenarios import load_scenarios
from app.benchmark.schema import BudgetState, RunRecord, Scenario
from app.benchmark.scoring import score_response

CATALOG_URL = "https://openrouter.ai/api/v1/models"
MAX_BUDGET_USD = 25.0
DEFAULT_RESERVE_USD = 1.0
MAX_OUTPUT_TOKENS = 4_000
DEFAULT_MODELS = tuple(option.id for option in MODEL_OPTIONS)
Analyzer = Callable[..., Awaitable[AnalyzeResponse]]


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()
    result: list[dict[str, Any]] = []
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        try:
            result.append(json.loads(line))
        except json.JSONDecodeError:
            if index == len(lines) - 1:
                break
            raise ValueError(f"corrupt JSONL record at {path}:{index + 1}") from None
    return result


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Atomically replace a JSONL artifact after appending one stable record."""
    records = read_jsonl(path)
    records.append(record)
    text = "".join(
        json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n" for item in records
    )
    _atomic_text(path, text)


def _git_sha() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


async def fetch_catalog(client: httpx.AsyncClient | None = None) -> dict[str, Any]:
    owned = client is None
    client = client or httpx.AsyncClient(timeout=30)
    try:
        response = await client.get(CATALOG_URL)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload.get("data"), list):
            raise ValueError("OpenRouter catalog response has no model data")
        return payload
    finally:
        if owned:
            await client.aclose()


def _catalog_models(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        item["id"]: item
        for item in snapshot.get("data", [])
        if isinstance(item, dict) and item.get("id")
    }


def _reserve(model_data: dict[str, Any], floor: float, *, lookup_cves: bool) -> float | None:
    pricing = model_data.get("pricing") or {}
    try:
        prompt = float(pricing["prompt"])
        completion = float(pricing["completion"])
    except (KeyError, TypeError, ValueError):
        return None
    if not all(math.isfinite(value) and value >= 0 for value in (prompt, completion)):
        return None
    # Final generation can try structured, JSON-object, and plain modes. CVE mode
    # can additionally make MAX_ROUNDS tool calls. Every request is capped below.
    calls = 3 + (MAX_ROUNDS if lookup_cves else 0)
    calculated = calls * (12_000 * prompt + MAX_OUTPUT_TOKENS * completion)
    return round(max(floor, calculated), 6)


def _fixture_suite_hash(scenarios: list[tuple[Scenario, str]]) -> str:
    manifest = {scenario.id: digest for scenario, digest in scenarios}
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def _prompt_hash(scenario: Scenario, lookup: bool) -> str:
    text = (
        build_system_prompt(with_tools=lookup)
        + "\n"
        + build_user_prompt(scenario.host, scenario.findings)
    )
    return hashlib.sha256(text.encode()).hexdigest()


def _key(record: dict[str, Any]) -> tuple[Any, ...]:
    return (
        record.get("schema_version"),
        record.get("fixture_sha256"),
        record.get("prompt_sha256"),
        record.get("model"),
        record.get("phase"),
        record.get("repeat"),
        record.get("lookup_mode"),
        record.get("seed"),
    )


def _frozen_tools(scenario: Scenario) -> tuple[Callable[..., Any], Callable[..., Any]]:
    async def search(query: str) -> list[dict[str, Any]]:
        query_lower = query.lower()
        for frozen_query, values in scenario.frozen_cve_search.items():
            if frozen_query.lower() in query_lower or query_lower in frozen_query.lower():
                return values
        return []

    async def verify(cve_id: str) -> tuple[bool | None, dict[str, Any] | None]:
        value = scenario.frozen_cve_verify.get(cve_id.upper())
        if value is None:
            return False, None
        data = dict(value)
        return data.pop("verified", True), data

    return search, verify


async def run_benchmark(
    output_dir: Path,
    *,
    models: list[str] | None = None,
    repeats: int = 3,
    budget_usd: float = MAX_BUDGET_USD,
    reserve_usd: float = DEFAULT_RESERVE_USD,
    seed: int = 20260724,
    lookup_cves: bool = False,
    phase: Literal["smoke", "measured", "all"] = "all",
    analyzer: Analyzer = analyze_findings,
    catalog_snapshot: dict[str, Any] | None = None,
) -> BudgetState:
    """Execute budget-capped calls sequentially; never touches the app DB."""
    if not math.isfinite(budget_usd) or not 0 < budget_usd <= MAX_BUDGET_USD:
        raise ValueError("budget must be finite, greater than zero, and no more than $25")
    if repeats < 1:
        raise ValueError("repeats must be at least 1")
    if not math.isfinite(reserve_usd) or reserve_usd <= 0:
        raise ValueError("reserve must be finite and greater than zero")
    if phase not in {"smoke", "measured", "all"}:
        raise ValueError("phase must be smoke, measured, or all")

    output_dir.mkdir(parents=True, exist_ok=True)
    runs_path, scores_path = output_dir / "runs.jsonl", output_dir / "scores.jsonl"
    old_runs = read_jsonl(runs_path)
    if any(item.get("schema_version") != SCHEMA_VERSION for item in old_runs):
        raise ValueError("existing runs.jsonl has an incompatible schema version")

    scenarios = load_scenarios()
    scenario_by_id = {scenario.id: scenario for scenario, _ in scenarios}
    fixture_hash_by_id = {scenario.id: digest for scenario, digest in scenarios}
    fixture_suite_sha256 = _fixture_suite_hash(scenarios)
    metadata_path = output_dir / "run-metadata.json"
    if old_runs:
        if not metadata_path.exists():
            raise ValueError(
                "existing runs lack fixture-suite metadata; use a new output directory"
            )
        try:
            existing_metadata = json.loads(metadata_path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("existing run metadata is unreadable") from exc
        if existing_metadata.get("fixture_suite_sha256") != fixture_suite_sha256:
            raise ValueError("fixture suite changed; use a new output directory")
    lookup_mode = "frozen" if lookup_cves else "disabled"
    for item in old_runs:
        scenario = scenario_by_id.get(str(item.get("scenario_id")))
        if item.get("lookup_mode") != lookup_mode or item.get("seed") != seed:
            raise ValueError("existing output directory contains a different experiment")
        if (
            scenario is None
            or item.get("fixture_sha256") != fixture_hash_by_id.get(scenario.id)
            or item.get("prompt_sha256") != _prompt_hash(scenario, lookup_cves)
        ):
            raise ValueError("production prompt or scenario changed; use a new output directory")

    completed = {_key(item) for item in old_runs if item.get("status") in {"completed", "failed"}}
    prior_costs = []
    for item in old_runs:
        response = item.get("response")
        if response is None:
            continue
        value = response.get("cost_usd")
        if not isinstance(value, int | float) or not math.isfinite(value) or value < 0:
            raise ValueError(
                "existing run has unknown or invalid cost; refusing further paid calls"
            )
        prior_costs.append(value)
    spent = sum(float(value) for value in prior_costs)

    existing_scores = {
        (item.get("run_id"), item.get("scorer_version")) for item in read_jsonl(scores_path)
    }
    for item in old_runs:
        score_key = (item.get("run_id"), SCORER_VERSION)
        if item.get("response") is not None and score_key not in existing_scores:
            scenario = scenario_by_id[str(item["scenario_id"])]
            score = score_response(
                str(item["run_id"]), str(item["model"]), scenario, item["response"]
            )
            append_jsonl(scores_path, score.model_dump(mode="json"))
            existing_scores.add(score_key)

    snapshot = catalog_snapshot or await fetch_catalog()
    _atomic_text(
        output_dir / "openrouter-catalog.json", json.dumps(snapshot, indent=2, sort_keys=True)
    )
    _atomic_text(
        metadata_path,
        json.dumps(
            {
                "schema_version": SCHEMA_VERSION,
                "scorer_version": SCORER_VERSION,
                "catalog_source": CATALOG_URL,
                "catalog_retrieved_at_utc": datetime.now(UTC).isoformat(),
                "seed": seed,
                "repeats": repeats,
                "lookup_cves": lookup_cves,
                "fixture_suite_sha256": fixture_suite_sha256,
                "fixture_hashes": fixture_hash_by_id,
                "max_output_tokens": MAX_OUTPUT_TOKENS,
                "phase": phase,
                "git_sha": _git_sha(),
            },
            indent=2,
            sort_keys=True,
        ),
    )
    available = _catalog_models(snapshot)
    selected = list(models or DEFAULT_MODELS)
    rng = random.Random(seed)
    rng.shuffle(selected)
    rng.shuffle(scenarios)
    clean = next(item for item in scenarios if item[0].id == "clean-minimal")
    smoke_tasks = [(model, clean, "smoke", -1) for model in selected]
    measured_tasks = [
        (model, scenario, "measured", repeat)
        for repeat in range(repeats)
        for model in selected
        for scenario in scenarios
    ]
    rng.shuffle(measured_tasks)
    tasks = (
        smoke_tasks
        if phase == "smoke"
        else measured_tasks
        if phase == "measured"
        else smoke_tasks + measured_tasks
    )
    state = BudgetState(cap_usd=budget_usd, spent_usd=spent, reserve_usd=reserve_usd)
    git_sha = _git_sha()
    smoke_passed = {
        str(item["model"])
        for item in old_runs
        if item.get("phase") == "smoke" and item.get("status") == "completed"
    }

    for model, (scenario, fixture_sha), task_phase, repeat in tasks:
        prompt_hash = _prompt_hash(scenario, lookup_cves)
        key = (
            SCHEMA_VERSION,
            fixture_sha,
            prompt_hash,
            model,
            task_phase,
            repeat,
            lookup_mode,
            seed,
        )
        if key in completed:
            continue
        if task_phase == "measured" and model not in smoke_passed:
            continue
        model_data = available.get(model)
        reserve = _reserve(model_data, reserve_usd, lookup_cves=lookup_cves) if model_data else None
        status, reason = "skipped", None
        response_data: dict[str, Any] | None = None
        if model_data is None:
            reason = "model unavailable in live OpenRouter catalog preflight"
        elif reserve is None:
            reason = "catalog pricing missing; refusing an unbounded paid call"
        elif state.spent_usd + reserve > budget_usd:
            state.stopped = True
            state.reason = "conservative pre-call reserve would exceed hard budget"
            append_jsonl(
                output_dir / "budget-events.jsonl",
                {
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                    "event": "stop",
                    "model": model,
                    "scenario_id": scenario.id,
                    "spent_usd": state.spent_usd,
                    "reserve_usd": reserve,
                    "cap_usd": budget_usd,
                    "reason": state.reason,
                },
            )
            break
        else:
            search, verify = _frozen_tools(scenario)
            response = await analyzer(
                scenario.host,
                scenario.findings,
                model,
                lookup_cves,
                cve_search=search if lookup_cves else None,
                # Keep post-response CVE validation deterministic in both modes.
                cve_verify=verify,
                max_tokens=MAX_OUTPUT_TOKENS,
            )
            response_data = response.model_dump(mode="json")
            cost = response.cost_usd
            if not isinstance(cost, int | float) or not math.isfinite(cost) or cost < 0:
                status = "failed"
                reason = "provider returned missing or invalid cost; runner failed closed"
                state.stopped = True
                state.reason = reason
            else:
                state.spent_usd += float(cost)
                status = "completed" if not response.error else "failed"
                reason = response.error
                if state.spent_usd >= budget_usd:
                    state.stopped = True
                    state.reason = "hard budget exhausted"

        record = RunRecord(
            schema_version=SCHEMA_VERSION,
            scorer_version=SCORER_VERSION,
            run_id=str(uuid.uuid4()),
            timestamp_utc=datetime.now(UTC).isoformat(),
            git_sha=git_sha,
            fixture_sha256=fixture_sha,
            prompt_sha256=prompt_hash,
            model=model,
            scenario_id=scenario.id,
            phase=task_phase,
            repeat=repeat,
            seed=seed,
            lookup_mode=lookup_mode,
            status=status,
            reason=reason,
            reserve_usd=reserve or reserve_usd,
            response=response_data,
        )
        append_jsonl(runs_path, record.model_dump(mode="json"))
        if response_data is not None:
            score = score_response(record.run_id, model, scenario, response_data)
            append_jsonl(scores_path, score.model_dump(mode="json"))
        completed.add(key)
        if task_phase == "smoke" and status == "completed":
            smoke_passed.add(model)
        if state.stopped:
            append_jsonl(
                output_dir / "budget-events.jsonl",
                {
                    "timestamp_utc": datetime.now(UTC).isoformat(),
                    "event": "stop",
                    "model": model,
                    "scenario_id": scenario.id,
                    "spent_usd": state.spent_usd,
                    "reserve_usd": reserve,
                    "cap_usd": budget_usd,
                    "reason": state.reason,
                },
            )
            break

    _atomic_text(output_dir / "budget.json", state.model_dump_json(indent=2))
    return state
