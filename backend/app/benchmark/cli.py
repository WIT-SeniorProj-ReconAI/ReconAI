"""Command line interface for live runs, rescoring, and portable reports."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from app.benchmark.report import generate_report
from app.benchmark.runner import DEFAULT_MODELS, _atomic_text, read_jsonl, run_benchmark
from app.benchmark.scenarios import load_scenarios
from app.benchmark.scoring import score_response


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Benchmark ReconAI analysis models")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run paid OpenRouter completions (never invoked implicitly)")
    run.add_argument("--output-dir", type=Path, default=Path("../benchmark-results"))
    run.add_argument("--models", nargs="+", default=list(DEFAULT_MODELS))
    run.add_argument("--repeats", type=int, default=3)
    run.add_argument("--budget-usd", type=float, default=25.0)
    run.add_argument("--reserve-usd", type=float, default=1.0)
    run.add_argument("--seed", type=int, default=20260724)
    run.add_argument(
        "--lookup-cves",
        action="store_true",
        help="use frozen fixture CVE tools (default: disabled)",
    )
    run.add_argument(
        "--phase",
        choices=("smoke", "measured", "all"),
        default="all",
        help="run compatibility smoke, gated measured calls, or both",
    )
    for command in ("score", "report"):
        item = sub.add_parser(command)
        item.add_argument("--output-dir", type=Path, default=Path("../benchmark-results"))
    return parser


def rescore(output_dir: Path) -> int:
    scenarios = {scenario.id: scenario for scenario, _ in load_scenarios()}
    runs = read_jsonl(output_dir / "runs.jsonl")
    scores_path = output_dir / "scores.jsonl"
    records = []
    for run in runs:
        if run.get("response") is None:
            continue
        score = score_response(
            run["run_id"], run["model"], scenarios[run["scenario_id"]], run["response"]
        )
        records.append(score.model_dump(mode="json"))
    text = "".join(
        json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n" for record in records
    )
    _atomic_text(scores_path, text)
    return len(records)


async def _main() -> None:
    args = _parser().parse_args()
    if args.command == "run":
        state = await run_benchmark(
            args.output_dir,
            models=args.models,
            repeats=args.repeats,
            budget_usd=args.budget_usd,
            reserve_usd=args.reserve_usd,
            seed=args.seed,
            lookup_cves=args.lookup_cves,
            phase=args.phase,
        )
        print(
            f"Benchmark stopped={state.stopped}; "
            f"recorded spend=${state.spent_usd:.6f}; artifacts={args.output_dir}"
        )
    elif args.command == "score":
        print(f"Wrote {rescore(args.output_dir)} score records")
    else:
        paths = generate_report(args.output_dir)
        print("Generated " + ", ".join(str(path) for path in paths.values()))


if __name__ == "__main__":
    asyncio.run(_main())
