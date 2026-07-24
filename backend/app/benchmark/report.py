"""Polished, portable benchmark reporting with Python-rendered charts."""

# Embedded HTML/CSS is kept literal so the standalone artifact remains easy to audit.
# ruff: noqa: E501

from __future__ import annotations

import base64
import csv
import hashlib
import html
import json
import math
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

os.environ.setdefault("MPLCONFIGDIR", "/tmp/reconai-matplotlib")
os.environ.setdefault("XDG_CACHE_HOME", "/tmp/reconai-cache")

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from matplotlib.figure import Figure
from matplotlib.ticker import FuncFormatter, PercentFormatter

from app.benchmark.runner import _atomic_text, read_jsonl

COMPONENTS = [
    "schema_reliability",
    "issue_coverage",
    "severity",
    "grounding",
    "cve_correctness",
    "remediation",
    "attack_chain",
]
COMPONENT_MAX = {
    "schema_reliability": 20,
    "issue_coverage": 25,
    "severity": 15,
    "grounding": 15,
    "cve_correctness": 10,
    "remediation": 10,
    "attack_chain": 5,
}
COMPONENT_LABELS = {
    "schema_reliability": "Schema",
    "issue_coverage": "Coverage",
    "severity": "Severity",
    "grounding": "Grounding",
    "cve_correctness": "CVE accuracy",
    "remediation": "Remediation",
    "attack_chain": "Attack chain",
}
VENDOR_COLORS = {
    "openai": "#0F9D7A",
    "anthropic": "#D97745",
    "google": "#4285F4",
    "deepseek": "#2563EB",
    "qwen": "#7C3AED",
    "moonshotai": "#DB2777",
}
SEVERITY_COLORS = {
    "critical": "#B42318",
    "high": "#E85D3F",
    "medium": "#F5A524",
    "low": "#3B82F6",
    "info": "#94A3B8",
}
INK = "#172033"
MUTED = "#667085"
GRID = "#E5EAF0"
ACCENT = "#0F766E"


def _summaries(runs: list[dict[str, Any]], scores: list[dict[str, Any]]) -> list[dict[str, Any]]:
    score_by_run = {item["run_id"]: item for item in scores}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        grouped[run["model"]].append(run)
    result = []
    for model, model_runs in sorted(grouped.items()):
        completed = [r for r in model_runs if r.get("status") == "completed"]
        measured = [r for r in model_runs if r.get("phase") == "measured"]
        model_scores = [score_by_run[r["run_id"]] for r in measured if r["run_id"] in score_by_run]
        responses = [r["response"] for r in model_runs if r.get("response") is not None]
        components = {
            name: round(
                sum(s.get("components", {}).get(name, 0) for s in model_scores)
                / max(1, len(model_scores)),
                3,
            )
            for name in COMPONENTS
        }
        result.append(
            {
                "model": model,
                "runs": len(model_runs),
                "completed": len(completed),
                "measured_runs": len(measured),
                "smoke_status": next(
                    (r.get("status") for r in model_runs if r.get("phase") == "smoke"),
                    "not-run",
                ),
                "reliability_pct": round(100 * len(completed) / max(1, len(model_runs)), 2),
                "mean_score": (
                    round(sum(s["total"] for s in model_scores) / len(model_scores), 3)
                    if model_scores
                    else None
                ),
                "total_cost_usd": round(sum(float(r.get("cost_usd") or 0) for r in responses), 6),
                "mean_latency_ms": round(
                    sum(float(r.get("latency_ms") or 0) for r in responses)
                    / max(1, len(responses)),
                    1,
                ),
                "input_tokens": sum(
                    int((r.get("usage") or {}).get("prompt_tokens") or 0) for r in responses
                ),
                "output_tokens": sum(
                    int((r.get("usage") or {}).get("completion_tokens") or 0) for r in responses
                ),
                "components": components,
            }
        )
    return result


def _label(model: str) -> str:
    return model.split("/", 1)[-1].replace("-", " ").title()


def _color(model: str) -> str:
    return VENDOR_COLORS.get(model.split("/", 1)[0], ACCENT)


def _rankable(summaries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in summaries if isinstance(item.get("mean_score"), int | float)]


def _style_axis(ax: Any, *, grid_axis: str = "x") -> None:
    ax.set_facecolor("white")
    ax.tick_params(colors=MUTED, labelsize=9, length=0)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.8, alpha=0.9)
    ax.set_axisbelow(True)
    for spine in ax.spines.values():
        spine.set_visible(False)


def _title(ax: Any, title: str, subtitle: str) -> None:
    ax.set_title(title, loc="left", color=INK, fontsize=16, fontweight="bold", pad=22)
    ax.text(
        0,
        1.01,
        subtitle,
        transform=ax.transAxes,
        color=MUTED,
        fontsize=9,
        va="bottom",
    )


def _empty_chart(title: str, message: str) -> Figure:
    fig, ax = plt.subplots(figsize=(10, 4.8))
    ax.axis("off")
    ax.text(0.5, 0.58, title, ha="center", va="center", fontsize=17, color=INK, weight="bold")
    ax.text(0.5, 0.44, message, ha="center", va="center", fontsize=11, color=MUTED)
    return fig


def _quality_chart(summaries: list[dict[str, Any]]) -> Figure:
    rows = sorted(_rankable(summaries), key=lambda x: x["mean_score"])
    if not rows:
        return _empty_chart("Automated score ranking", "No measured scores are available.")
    fig, ax = plt.subplots(figsize=(10, max(5.8, len(rows) * 0.42)))
    y = np.arange(len(rows))
    values = [row["mean_score"] for row in rows]
    ax.barh(y, values, color=[_color(row["model"]) for row in rows], height=0.62)
    ax.set_yticks(y, [_label(row["model"]) for row in rows])
    ax.set_xlim(0, 105)
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:.0f}"))
    for index, value in enumerate(values):
        ax.text(value + 1, index, f"{value:.1f}", va="center", color=INK, fontsize=9, weight="bold")
    _style_axis(ax)
    _title(
        ax,
        "Automated score ranking",
        "Mean deterministic scorer result across all measured scenarios · 100 point scale",
    )
    fig.tight_layout()
    return fig


def _pareto_chart(summaries: list[dict[str, Any]]) -> Figure:
    rows = [row for row in _rankable(summaries) if row["total_cost_usd"] > 0]
    if not rows:
        return _empty_chart(
            "Quality versus cost", "No measured quality and cost data are available."
        )
    fig, ax = plt.subplots(figsize=(12, 7.2))
    costs = np.array([row["total_cost_usd"] for row in rows])
    scores = np.array([row["mean_score"] for row in rows])
    latencies = np.array([max(1, row["mean_latency_ms"]) for row in rows])
    sizes = 90 + 330 * np.sqrt(latencies / latencies.max())
    frontier = []
    for row in rows:
        dominated = any(
            other is not row
            and other["total_cost_usd"] <= row["total_cost_usd"]
            and other["mean_score"] >= row["mean_score"]
            and (
                other["total_cost_usd"] < row["total_cost_usd"]
                or other["mean_score"] > row["mean_score"]
            )
            for other in rows
        )
        if not dominated:
            frontier.append(row)
    frontier.sort(key=lambda item: item["total_cost_usd"])
    if len(frontier) > 1:
        ax.plot(
            [row["total_cost_usd"] for row in frontier],
            [row["mean_score"] for row in frontier],
            color=ACCENT,
            linewidth=2,
            linestyle="--",
            alpha=0.65,
            zorder=1,
        )
    for index, row in enumerate(rows):
        is_frontier = row in frontier
        ax.scatter(
            row["total_cost_usd"],
            row["mean_score"],
            s=sizes[index],
            color=_color(row["model"]),
            edgecolor=INK if is_frontier else "white",
            linewidth=1.8 if is_frontier else 1,
            alpha=0.9,
            zorder=3,
        )
        ax.annotate(
            _label(row["model"]),
            (row["total_cost_usd"], row["mean_score"]),
            xytext=(7, 5 if index % 2 == 0 else -11),
            textcoords="offset points",
            fontsize=8,
            color=INK,
        )
    if costs.max() / max(costs.min(), 1e-9) > 15:
        ax.set_xscale("log")
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"${value:.3g}"))
    ax.set_xlabel("Total recorded cost · logarithmic when needed", color=MUTED, labelpad=12)
    ax.set_ylabel("Mean quality score", color=MUTED, labelpad=12)
    ax.set_ylim(max(0, scores.min() - 8), min(102, scores.max() + 7))
    _style_axis(ax, grid_axis="both")
    _title(
        ax,
        "Quality versus cost",
        "Outlined points form the Pareto frontier · bubble area indicates mean latency",
    )
    fig.tight_layout()
    return fig


def _token_chart(summaries: list[dict[str, Any]]) -> Figure:
    rows = sorted(summaries, key=lambda x: x["input_tokens"] + x["output_tokens"])
    if not rows:
        return _empty_chart("Token consumption", "No token telemetry is available.")
    fig, ax = plt.subplots(figsize=(10, max(5.8, len(rows) * 0.42)))
    y = np.arange(len(rows))
    inputs = np.array([row["input_tokens"] for row in rows])
    outputs = np.array([row["output_tokens"] for row in rows])
    ax.barh(y, inputs, color="#9AD8C8", label="Input", height=0.62)
    ax.barh(y, outputs, left=inputs, color=ACCENT, label="Output", height=0.62)
    ax.set_yticks(y, [_label(row["model"]) for row in rows])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value / 1000:.0f}k"))
    ax.legend(frameon=False, loc="lower right", ncol=2, labelcolor=INK)
    _style_axis(ax)
    _title(
        ax,
        "Token consumption",
        "Provider-reported input and output tokens across smoke and measured runs",
    )
    fig.tight_layout()
    return fig


def _cost_chart(summaries: list[dict[str, Any]]) -> Figure:
    rows = sorted(summaries, key=lambda x: x["total_cost_usd"])
    if not rows:
        return _empty_chart("Recorded cost", "No provider cost telemetry is available.")
    fig, ax = plt.subplots(figsize=(10, max(5.8, len(rows) * 0.42)))
    y = np.arange(len(rows))
    values = [row["total_cost_usd"] for row in rows]
    ax.barh(y, values, color=[_color(row["model"]) for row in rows], height=0.62)
    ax.set_yticks(y, [_label(row["model"]) for row in rows])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"${value:.2f}"))
    for index, value in enumerate(values):
        ax.text(
            value + max(values) * 0.012, index, f"${value:.3f}", va="center", color=INK, fontsize=8
        )
    ax.set_xlim(0, max(values) * 1.18 if max(values) else 1)
    _style_axis(ax)
    _title(ax, "Recorded cost", "Provider-reported cost, including failed and compatibility calls")
    fig.tight_layout()
    return fig


def _latency_chart(runs: list[dict[str, Any]]) -> Figure:
    grouped: dict[str, list[float]] = defaultdict(list)
    for run in runs:
        response = run.get("response") or {}
        latency = response.get("latency_ms")
        if isinstance(latency, int | float) and latency > 0:
            grouped[run["model"]].append(float(latency) / 1000)
    if not grouped:
        return _empty_chart("Latency distribution", "No latency telemetry is available.")
    ordered = sorted(grouped, key=lambda model: np.median(grouped[model]), reverse=True)
    fig, ax = plt.subplots(figsize=(10, max(6, len(ordered) * 0.45)))
    box = ax.boxplot(
        [grouped[model] for model in ordered],
        orientation="horizontal",
        tick_labels=[_label(model) for model in ordered],
        patch_artist=True,
        widths=0.58,
        showfliers=True,
        medianprops={"color": "white", "linewidth": 1.8},
        whiskerprops={"color": "#98A2B3"},
        capprops={"color": "#98A2B3"},
        flierprops={
            "marker": "o",
            "markersize": 3,
            "markerfacecolor": "#CBD5E1",
            "markeredgecolor": "none",
        },
    )
    for patch, model in zip(box["boxes"], ordered, strict=True):
        patch.set_facecolor(_color(model))
        patch.set_alpha(0.86)
        patch.set_edgecolor("none")
    maximum = max(max(values) for values in grouped.values())
    minimum = min(min(values) for values in grouped.values())
    if maximum / max(minimum, 0.001) > 20:
        ax.set_xscale("log")
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:g}s"))
    ax.set_xlabel("End-to-end model latency", color=MUTED, labelpad=12)
    _style_axis(ax)
    _title(
        ax,
        "Latency distribution",
        "Per-call spread; boxes show quartiles and the white line is the median",
    )
    fig.tight_layout()
    return fig


def _radar_chart(summaries: list[dict[str, Any]]) -> Figure:
    rows = sorted(_rankable(summaries), key=lambda x: x["mean_score"], reverse=True)[:5]
    if not rows:
        return _empty_chart("Quality dimensions", "No measured component scores are available.")
    labels = [COMPONENT_LABELS[name] for name in COMPONENTS]
    angles = np.linspace(0, 2 * np.pi, len(COMPONENTS), endpoint=False).tolist()
    angles += angles[:1]
    fig, ax = plt.subplots(figsize=(9, 8), subplot_kw={"polar": True})
    for row in rows:
        values = [100 * row["components"][name] / COMPONENT_MAX[name] for name in COMPONENTS]
        values += values[:1]
        color = _color(row["model"])
        ax.plot(angles, values, linewidth=2.1, label=_label(row["model"]), color=color)
        ax.fill(angles, values, color=color, alpha=0.055)
    ax.set_xticks(angles[:-1], labels, color=INK, fontsize=9)
    ax.set_ylim(0, 100)
    ax.set_yticks([25, 50, 75, 100], ["25", "50", "75", "100"], color="#98A2B3", fontsize=8)
    ax.grid(color=GRID, linewidth=0.8)
    ax.spines["polar"].set_color(GRID)
    ax.legend(
        loc="lower center",
        bbox_to_anchor=(0.5, -0.19),
        frameon=False,
        ncol=2,
        fontsize=8,
        labelcolor=INK,
    )
    ax.set_title("Quality dimensions", color=INK, fontsize=16, fontweight="bold", pad=24)
    fig.text(
        0.5,
        0.94,
        "Top five models · each dimension normalized to its scoring maximum",
        ha="center",
        color=MUTED,
        fontsize=9,
    )
    fig.tight_layout()
    return fig


def _scenario_heatmap(runs: list[dict[str, Any]], scores: list[dict[str, Any]]) -> Figure:
    score_map = {score["run_id"]: score for score in scores}
    grouped: dict[tuple[str, str], list[float]] = defaultdict(list)
    for run in runs:
        if run.get("phase") != "measured" or run["run_id"] not in score_map:
            continue
        grouped[(run["model"], run["scenario_id"])].append(score_map[run["run_id"]]["total"])
    models = sorted(
        {model for model, _ in grouped},
        key=lambda model: np.mean(
            [v for (m, _), values in grouped.items() if m == model for v in values]
        ),
        reverse=True,
    )
    scenarios = sorted({scenario for _, scenario in grouped})
    if not models or not scenarios:
        return _empty_chart("Scenario performance", "No measured scenario scores are available.")
    matrix = np.full((len(models), len(scenarios)), np.nan)
    for row, model in enumerate(models):
        for column, scenario in enumerate(scenarios):
            values = grouped.get((model, scenario), [])
            if values:
                matrix[row, column] = np.mean(values)
    fig, ax = plt.subplots(figsize=(12, max(7, len(models) * 0.46)))
    image = ax.imshow(matrix, cmap="RdYlGn", vmin=30, vmax=100, aspect="auto")
    ax.set_xticks(
        np.arange(len(scenarios)),
        [item.replace("-", " ").title() for item in scenarios],
        rotation=24,
        ha="right",
    )
    ax.set_yticks(np.arange(len(models)), [_label(model) for model in models])
    for row in range(len(models)):
        for column in range(len(scenarios)):
            value = matrix[row, column]
            if not math.isnan(value):
                ax.text(
                    column,
                    row,
                    f"{value:.0f}",
                    ha="center",
                    va="center",
                    color="white" if value < 54 or value > 83 else INK,
                    fontsize=8,
                    weight="bold",
                )
    colorbar = fig.colorbar(image, ax=ax, fraction=0.025, pad=0.02)
    colorbar.outline.set_visible(False)
    colorbar.ax.tick_params(colors=MUTED, labelsize=8, length=0)
    ax.tick_params(colors=MUTED, labelsize=8, length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    _title(
        ax, "Scenario performance", "Mean automated score by model and frozen benchmark scenario"
    )
    fig.tight_layout()
    return fig


def _reliability_chart(summaries: list[dict[str, Any]]) -> Figure:
    rows = sorted(summaries, key=lambda x: (x["reliability_pct"], x.get("mean_score") or 0))
    if not rows:
        return _empty_chart("Reliability", "No run status data are available.")
    fig, ax = plt.subplots(figsize=(10, max(5.8, len(rows) * 0.42)))
    y = np.arange(len(rows))
    values = [row["reliability_pct"] for row in rows]
    colors = ["#D92D20" if value < 80 else "#F79009" if value < 100 else ACCENT for value in values]
    ax.barh(y, values, color=colors, height=0.58)
    ax.set_yticks(y, [_label(row["model"]) for row in rows])
    ax.set_xlim(0, 105)
    ax.xaxis.set_major_formatter(PercentFormatter(100))
    for index, (value, row) in enumerate(zip(values, rows, strict=True)):
        ax.text(
            value + 1,
            index,
            f"{row['completed']}/{row['runs']}",
            va="center",
            fontsize=8,
            color=INK,
        )
    _style_axis(ax)
    _title(
        ax,
        "Reliability",
        "Completed calls across smoke and measured phases · labels show completed / attempted",
    )
    fig.tight_layout()
    return fig


def _severity_chart(runs: list[dict[str, Any]]) -> Figure:
    grouped: dict[str, Counter[str]] = defaultdict(Counter)
    for run in runs:
        report = (run.get("response") or {}).get("report") or {}
        for finding in report.get("findings") or []:
            grouped[run["model"]][str(finding.get("severity") or "info").lower()] += 1
    if not grouped:
        return _empty_chart("Finding severity profile", "No model findings are available.")
    severities = ["critical", "high", "medium", "low", "info"]
    models = sorted(grouped, key=lambda model: sum(grouped[model].values()))
    fig, ax = plt.subplots(figsize=(10, max(5.8, len(models) * 0.42)))
    y = np.arange(len(models))
    left = np.zeros(len(models))
    for severity in severities:
        values = np.array([grouped[model][severity] for model in models])
        ax.barh(
            y,
            values,
            left=left,
            color=SEVERITY_COLORS[severity],
            height=0.62,
            label=severity.title(),
        )
        left += values
    ax.set_yticks(y, [_label(model) for model in models])
    ax.xaxis.set_major_formatter(FuncFormatter(lambda value, _: f"{value:.0f}"))
    ax.legend(frameon=False, loc="lower right", ncol=5, fontsize=8, labelcolor=INK)
    _style_axis(ax)
    _title(
        ax,
        "Finding severity profile",
        "Aggregate findings emitted by each model across all successful reports",
    )
    fig.tight_layout()
    return fig


def _save_chart(fig: Figure, directory: Path, name: str) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    svg = directory / f"{name}.svg"
    png = directory / f"{name}.png"
    fig.savefig(svg, format="svg", bbox_inches="tight", facecolor="white", metadata={"Date": None})
    fig.savefig(
        png,
        format="png",
        dpi=180,
        bbox_inches="tight",
        facecolor="white",
        metadata={"Software": "ReconAI benchmark"},
    )
    plt.close(fig)
    return svg, png


def _embedded_svg(path: Path, alt: str) -> str:
    encoded = base64.b64encode(path.read_bytes()).decode("ascii")
    return f'<img class="chart-image" src="data:image/svg+xml;base64,{encoded}" alt="{html.escape(alt, quote=True)}">'


def _format_cost(value: float) -> str:
    return f"${value:.4f}" if value < 0.1 else f"${value:.3f}"


def _winner_cards(summaries: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any], str, str]]:
    rows = _rankable(summaries)
    if not rows:
        return []
    quality = max(rows, key=lambda row: row["mean_score"])
    value = max(rows, key=lambda row: row["mean_score"] / max(row["total_cost_usd"], 1e-9))
    fastest = min(
        (row for row in rows if row["mean_latency_ms"] > 0), key=lambda row: row["mean_latency_ms"]
    )
    reliable = max(rows, key=lambda row: (row["reliability_pct"], row["mean_score"]))
    return [
        ("Highest automated score", quality, f"{quality['mean_score']:.1f} / 100", "quality"),
        (
            "Best value",
            value,
            f"{value['mean_score'] / max(value['total_cost_usd'], 1e-9):,.0f} pts / $",
            "value",
        ),
        ("Fastest", fastest, f"{fastest['mean_latency_ms'] / 1000:.1f}s mean", "speed"),
        ("Most reliable", reliable, f"{reliable['reliability_pct']:.1f}% complete", "reliability"),
    ]


def _report_html(
    runs: list[dict[str, Any]],
    scores: list[dict[str, Any]],
    summaries: list[dict[str, Any]],
    charts: dict[str, Path],
) -> str:
    measured = [run for run in runs if run.get("phase") == "measured"]
    completed = [run for run in measured if run.get("status") == "completed"]
    total_cost = sum(float((run.get("response") or {}).get("cost_usd") or 0) for run in runs)
    input_tokens = sum(
        int(((run.get("response") or {}).get("usage") or {}).get("prompt_tokens") or 0)
        for run in runs
    )
    output_tokens = sum(
        int(((run.get("response") or {}).get("usage") or {}).get("completion_tokens") or 0)
        for run in runs
    )
    ranked = sorted(_rankable(summaries), key=lambda row: row["mean_score"], reverse=True)
    rank = {row["model"]: index + 1 for index, row in enumerate(ranked)}

    winners = "".join(
        f"""<article class="winner {kind}"><div class="winner-kicker">{html.escape(title)}</div>
        <div class="winner-model">{html.escape(_label(row["model"]))}</div>
        <div class="winner-vendor">{html.escape(row["model"].split("/", 1)[0])}</div>
        <div class="winner-metric">{html.escape(metric)}</div></article>"""
        for title, row, metric, kind in _winner_cards(summaries)
    )
    table_rows = "".join(
        f"""<tr><td class="rank">{rank.get(row["model"], "—")}</td><td><strong>{html.escape(_label(row["model"]))}</strong><span class="vendor">{html.escape(row["model"].split("/", 1)[0])}</span></td>
        <td><span class="score-pill">{row["mean_score"]:.1f}</span></td><td>{row["reliability_pct"]:.1f}%</td>
        <td>{_format_cost(row["total_cost_usd"])}</td><td>{row["mean_latency_ms"] / 1000:.1f}s</td>
        <td>{row["input_tokens"] + row["output_tokens"]:,}</td></tr>"""
        for row in ranked
    )
    outputs = "".join(
        f"""<details class="output-item" data-model="{html.escape(run["model"], quote=True)}" data-scenario="{html.escape(run["scenario_id"], quote=True)}">
        <summary><span class="status {html.escape(run["status"])}"></span><strong>{html.escape(_label(run["model"]))}</strong><span>{html.escape(run["scenario_id"].replace("-", " ").title())}</span><span>{html.escape(run["phase"])} · repeat {run["repeat"]}</span></summary>
        <pre>{html.escape(json.dumps(run.get("response") or {"reason": run.get("reason")}, indent=2, sort_keys=True))}</pre></details>"""
        for run in runs
    )
    models = "".join(
        f'<option value="{html.escape(model, quote=True)}">{html.escape(_label(model))}</option>'
        for model in sorted({run["model"] for run in runs})
    )
    scenarios = "".join(
        f'<option value="{html.escape(scenario, quote=True)}">{html.escape(scenario.replace("-", " ").title())}</option>'
        for scenario in sorted({run["scenario_id"] for run in runs})
    )

    def chart(name: str, alt: str) -> str:
        return _embedded_svg(charts[name], alt)

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<title>ReconAI · Model Benchmark</title><style>
:root{{--paper:#f5f7fa;--surface:#fff;--ink:#172033;--muted:#667085;--line:#e4e7ec;--teal:#0f766e;--navy:#132238;--green:#087f5b;--amber:#b54708;--red:#b42318}}*{{box-sizing:border-box}}html{{scroll-behavior:smooth}}body{{margin:0;background:var(--paper);color:var(--ink);font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}.shell{{max-width:1480px;margin:auto;padding:28px}}.hero{{position:relative;overflow:hidden;background:linear-gradient(120deg,#102136 0%,#163b46 58%,#0f766e 120%);color:white;border-radius:26px;padding:48px 52px;box-shadow:0 24px 60px rgba(16,33,54,.18)}}.hero:after{{content:"";position:absolute;width:420px;height:420px;border:1px solid rgba(255,255,255,.12);border-radius:50%;right:-130px;top:-230px;box-shadow:0 0 0 72px rgba(255,255,255,.035),0 0 0 144px rgba(255,255,255,.025)}}.eyebrow{{position:relative;z-index:1;text-transform:uppercase;letter-spacing:.18em;font-size:11px;font-weight:800;color:#91e7d4}}h1{{position:relative;z-index:1;font-size:clamp(34px,5vw,62px);line-height:1.02;letter-spacing:-.045em;margin:12px 0 18px;max-width:800px}}.hero p{{position:relative;z-index:1;max-width:760px;font-size:16px;color:#d5e6e9;margin:0}}.stats{{position:relative;z-index:1;display:flex;gap:28px;flex-wrap:wrap;margin-top:34px}}.stat strong{{display:block;font-size:22px;letter-spacing:-.02em}}.stat span{{color:#b9d1d5;font-size:12px}}.section{{margin-top:42px}}.section-head{{display:flex;align-items:end;justify-content:space-between;gap:20px;margin:0 2px 18px}}.section-head h2{{font-size:26px;letter-spacing:-.025em;margin:0}}.section-head p{{color:var(--muted);margin:5px 0 0;max-width:700px}}.winner-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:16px}}.winner{{background:var(--surface);border:1px solid var(--line);border-radius:18px;padding:22px;box-shadow:0 5px 20px rgba(16,24,40,.05);border-top:4px solid var(--teal)}}.winner.value{{border-top-color:#7c3aed}}.winner.speed{{border-top-color:#2563eb}}.winner.reliability{{border-top-color:#d97706}}.winner-kicker{{text-transform:uppercase;letter-spacing:.12em;font-size:10px;font-weight:800;color:var(--muted)}}.winner-model{{font-size:20px;font-weight:800;margin-top:12px;line-height:1.15}}.winner-vendor{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;margin-top:4px}}.winner-metric{{font-size:18px;color:var(--teal);font-weight:750;margin-top:18px}}.chart-grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}}.chart-card{{background:var(--surface);border:1px solid var(--line);border-radius:20px;padding:18px;box-shadow:0 6px 24px rgba(16,24,40,.045)}}.chart-card.wide{{grid-column:1/-1}}.chart-image{{display:block;width:100%;height:auto;border-radius:10px}}.table-card{{background:white;border:1px solid var(--line);border-radius:20px;overflow:auto;box-shadow:0 6px 24px rgba(16,24,40,.045)}}table{{border-collapse:collapse;width:100%;min-width:760px}}th{{background:#f8fafc;color:var(--muted);font-size:10px;letter-spacing:.1em;text-transform:uppercase;text-align:right;padding:13px 16px;border-bottom:1px solid var(--line)}}th:nth-child(2),td:nth-child(2){{text-align:left}}td{{text-align:right;padding:13px 16px;border-bottom:1px solid #edf0f3}}tr:last-child td{{border-bottom:0}}.rank{{font-weight:800;color:#98a2b3;width:44px}}.vendor{{display:block;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.08em}}.score-pill{{display:inline-block;min-width:52px;text-align:center;background:#e6f5f1;color:#087f5b;border-radius:999px;padding:4px 9px;font-weight:800}}.method{{display:grid;grid-template-columns:1.4fr 1fr;gap:18px}}.method article{{background:white;border:1px solid var(--line);border-radius:18px;padding:24px}}.method h3{{margin-top:0;font-size:17px}}.method p,.method li{{color:var(--muted)}}.method ul{{padding-left:18px}}.output-panel{{background:white;border:1px solid var(--line);border-radius:20px;padding:22px}}.filters{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}}select{{appearance:none;background:#f8fafc;border:1px solid #d0d5dd;border-radius:9px;color:var(--ink);padding:9px 34px 9px 11px}}.output-item{{border-top:1px solid var(--line)}}.output-item:first-of-type{{border-top:0}}summary{{cursor:pointer;display:grid;grid-template-columns:12px minmax(170px,1.2fr) minmax(160px,1fr) minmax(150px,.8fr);gap:10px;align-items:center;padding:14px 4px;color:var(--muted)}}summary strong{{color:var(--ink)}}.status{{width:8px;height:8px;border-radius:50%;background:#98a2b3}}.status.completed{{background:#12b76a}}.status.failed{{background:#f04438}}pre{{white-space:pre-wrap;overflow:auto;max-height:520px;background:#101828;color:#d0d5dd;border-radius:12px;padding:18px;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}}footer{{color:var(--muted);font-size:12px;padding:38px 4px 18px}}@media(max-width:1000px){{.winner-grid{{grid-template-columns:repeat(2,1fr)}}.chart-grid,.method{{grid-template-columns:1fr}}.chart-card.wide{{grid-column:auto}}}}@media(max-width:640px){{.shell{{padding:12px}}.hero{{padding:32px 24px;border-radius:18px}}.winner-grid{{grid-template-columns:1fr}}summary{{grid-template-columns:12px 1fr}}summary span:last-child{{display:none}}}}
</style></head><body><div class="shell"><header class="hero"><div class="eyebrow">ReconAI · Model intelligence</div><h1>Security analysis model benchmark</h1><p>A reproducible comparison of quality, cost, latency, and reliability across frozen authorized reconnaissance scenarios. All visualizations are rendered in Python from the recorded benchmark artifacts.</p><div class="stats"><div class="stat"><strong>{len(summaries)}</strong><span>models compared</span></div><div class="stat"><strong>{len(measured)}</strong><span>measured calls</span></div><div class="stat"><strong>{100 * len(completed) / max(1, len(measured)):.1f}%</strong><span>completion rate</span></div><div class="stat"><strong>${total_cost:.3f}</strong><span>recorded spend</span></div><div class="stat"><strong>{(input_tokens + output_tokens) / 1000:,.0f}k</strong><span>total tokens</span></div></div></header>
<section class="section"><div class="section-head"><div><h2>Executive view</h2><p>The strongest decision signals, based only on measured quality and provider telemetry.</p></div></div><div class="winner-grid">{winners}</div></section>
<section class="section"><div class="section-head"><div><h2>Decision matrix</h2><p>Automated benchmark ranking with the operational trade-offs needed for a production choice.</p></div></div><div class="table-card"><table><thead><tr><th>#</th><th>Model</th><th>Auto score</th><th>Reliability</th><th>Cost</th><th>Mean latency</th><th>Tokens</th></tr></thead><tbody>{table_rows}</tbody></table></div></section>
<section class="section"><div class="section-head"><div><h2>Quality and value</h2><p>Use the frontier to identify efficient candidates, then inspect consistency across scenarios and scoring dimensions.</p></div></div><div class="chart-grid"><article class="chart-card wide">{chart("pareto", "Quality versus cost Pareto chart")}</article><article class="chart-card">{chart("quality", "Automated score ranking")}</article><article class="chart-card">{chart("radar", "Quality dimensions radar chart")}</article><article class="chart-card wide">{chart("heatmap", "Scenario performance heatmap")}</article></div></section>
<section class="section"><div class="section-head"><div><h2>Operational profile</h2><p>Recorded consumption, responsiveness, completion behavior, and output severity mix.</p></div></div><div class="chart-grid"><article class="chart-card">{chart("latency", "Latency distribution")}</article><article class="chart-card">{chart("reliability", "Reliability chart")}</article><article class="chart-card">{chart("cost", "Recorded cost by model")}</article><article class="chart-card">{chart("tokens", "Token consumption by model")}</article><article class="chart-card wide">{chart("severity", "Finding severity profile")}</article></div></section>
<section class="section"><div class="section-head"><div><h2>How to read this report</h2><p>Automated scores support comparison; they do not replace expert review of the underlying security analysis.</p></div></div><div class="method"><article><h3>Benchmark design</h3><ul><li>Five frozen, hashed synthetic scenarios with three measured repetitions per model.</li><li>Smoke calls establish compatibility but are excluded from quality rankings.</li><li>Scores combine schema reliability, coverage, severity, grounding, CVE accuracy, remediation, and attack-chain reasoning.</li><li>Cost and latency include provider-reported failed calls where telemetry was available.</li></ul></article><article><h3>Selection guidance</h3><p>Start with models on the cost-quality frontier. Prefer consistent scenario performance and high reliability over a narrow aggregate lead. Review the blinded human-scoring worksheet and raw model outputs before a production decision.</p></article></div></section>
<section class="section"><div class="section-head"><div><h2>Recorded outputs</h2><p>Detailed evidence for audit and qualitative review. Filters affect this section only; charts remain the canonical full-dataset view.</p></div></div><div class="output-panel"><div class="filters"><label>Model <select id="modelFilter"><option value="all">All models</option>{models}</select></label><label>Scenario <select id="scenarioFilter"><option value="all">All scenarios</option>{scenarios}</select></label></div><div id="outputs">{outputs}</div></div></section>
<footer>Standalone ReconAI benchmark artifact · Python-rendered charts · no external fonts, scripts, images, or trademark assets.</footer></div><script>const mf=document.getElementById('modelFilter'),sf=document.getElementById('scenarioFilter');function applyFilters(){{document.querySelectorAll('.output-item').forEach(x=>{{x.hidden=!((mf.value==='all'||x.dataset.model===mf.value)&&(sf.value==='all'||x.dataset.scenario===sf.value))}})}}mf.onchange=sf.onchange=applyFilters;</script></body></html>"""


def generate_report(output_dir: Path) -> dict[str, Path]:
    runs = read_jsonl(output_dir / "runs.jsonl")
    scores = read_jsonl(output_dir / "scores.jsonl")
    summaries = _summaries(runs, scores)
    summary_json = output_dir / "summary.json"
    _atomic_text(summary_json, json.dumps({"models": summaries}, indent=2, sort_keys=True))

    summary_csv = output_dir / "summary.csv"
    with summary_csv.open("w", newline="", encoding="utf-8") as handle:
        fields = [
            "model",
            "runs",
            "completed",
            "reliability_pct",
            "mean_score",
            "total_cost_usd",
            "mean_latency_ms",
            "input_tokens",
            "output_tokens",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows({key: row[key] for key in fields} for row in summaries)

    review_csv = output_dir / "human-review-template.csv"
    with review_csv.open("w", newline="", encoding="utf-8") as handle:
        fields = [
            "blind_id",
            "scenario_id",
            "phase",
            "repeat",
            "automated_score",
            "human_grounding_1_5",
            "human_actionability_1_5",
            "human_clarity_1_5",
            "reviewer_notes",
        ]
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        score_map = {score["run_id"]: score["total"] for score in scores}
        for run in runs:
            writer.writerow(
                {
                    "blind_id": f"run-{run['run_id'][:8]}",
                    "scenario_id": run["scenario_id"],
                    "phase": run["phase"],
                    "repeat": run["repeat"],
                    "automated_score": score_map.get(run["run_id"], ""),
                    "human_grounding_1_5": "",
                    "human_actionability_1_5": "",
                    "human_clarity_1_5": "",
                    "reviewer_notes": "",
                }
            )

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titleweight": "bold",
            "figure.facecolor": "white",
            "savefig.facecolor": "white",
            "svg.fonttype": "none",
            "svg.hashsalt": "reconai-benchmark",
        }
    )
    charts_dir = output_dir / "charts"
    figures = {
        "quality": _quality_chart(summaries),
        "pareto": _pareto_chart(summaries),
        "tokens": _token_chart(summaries),
        "cost": _cost_chart(summaries),
        "latency": _latency_chart(runs),
        "radar": _radar_chart(summaries),
        "heatmap": _scenario_heatmap(runs, scores),
        "reliability": _reliability_chart(summaries),
        "severity": _severity_chart(runs),
    }
    chart_svgs: dict[str, Path] = {}
    chart_pngs: dict[str, Path] = {}
    for name, figure in figures.items():
        svg, png = _save_chart(figure, charts_dir, name)
        chart_svgs[name] = svg
        chart_pngs[name] = png

    report_path = output_dir / "report.html"
    _atomic_text(report_path, _report_html(runs, scores, summaries, chart_svgs))
    export_path = output_dir / "EXPORTS.md"
    export_text = (
        "# Chart exports\n\nAll report charts were generated in Python with Matplotlib. "
        "Each chart is available under `charts/` as standalone SVG and 180-DPI PNG. "
        "The SVG versions are embedded into `report.html`, which remains fully standalone.\n"
    )
    _atomic_text(export_path, export_text)
    warning_path = output_dir / "EXPORT_WARNINGS.txt"
    _atomic_text(warning_path, "No export warnings. See EXPORTS.md for generated files.\n")
    manifest_path = output_dir / "SHA256SUMS.json"
    artifact_files = [
        path for path in output_dir.iterdir() if path.is_file() and path.name != manifest_path.name
    ] + sorted(charts_dir.glob("*.*"))
    manifest = {
        str(path.relative_to(output_dir)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(artifact_files)
    }
    _atomic_text(manifest_path, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    result = {
        "html": report_path,
        "summary_json": summary_json,
        "summary_csv": summary_csv,
        "review_csv": review_csv,
        "exports": export_path,
        "warnings": warning_path,
        "manifest": manifest_path,
    }
    result.update({f"chart_{name}_svg": path for name, path in chart_svgs.items()})
    result.update({f"chart_{name}_png": path for name, path in chart_pngs.items()})
    return result
