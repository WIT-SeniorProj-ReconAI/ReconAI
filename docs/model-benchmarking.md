# ReconAI model benchmarking

ReconAI includes an **explicitly invoked**, DB-free benchmark for comparing the curated
OpenRouter model catalog on synthetic, authorized reconnaissance evidence. It does not read,
write, migrate, or clear the application database. Running tests, scoring, or reporting makes
no paid API calls.

## Install and commands

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Paid/live phase 1: compatibility smoke only.
python -m app.benchmark.cli run \
  --output-dir ../benchmark-results \
  --phase smoke --repeats 3 --budget-usd 24.99 --reserve-usd 1 --seed 20260724

# Review smoke failures, then run the gated measured phase.
python -m app.benchmark.cli run \
  --output-dir ../benchmark-results \
  --phase measured --repeats 3 --budget-usd 24.99 --reserve-usd 1 --seed 20260724

# A narrow smoke/measurement run (still paid):
python -m app.benchmark.cli run --output-dir ../benchmark-results \
  --models openai/gpt-4.1-mini anthropic/claude-opus-5 moonshotai/kimi-k3 \
  --repeats 1 --budget-usd 5

# Free/offline after runs exist:
python -m app.benchmark.cli score --output-dir ../benchmark-results
python -m app.benchmark.cli report --output-dir ../benchmark-results
```

`OPENROUTER_API_KEY` is read by the existing production OpenRouter client. It is never put
in benchmark records, snapshots, reports, or console output. The runner always uses the
production `analyze_findings()` seam: the real system/user prompt, structured JSON Schema →
JSON object → plain response fallbacks, tolerant parser, usage/cost normalization, optional
CVE tool loop, CVE validation, and `AnalyzeResponse` schema.

Container command (writes to the host's `./benchmark-results`; the full command override is
intentional so the profile cannot accidentally start paid work):

```bash
docker compose --profile benchmark run --rm benchmark \
  python -m app.benchmark.cli run --output-dir /benchmark-results \
  --phase smoke --repeats 3 --budget-usd 24.99

# After reviewing smoke results:
docker compose --profile benchmark run --rm benchmark \
  python -m app.benchmark.cli run --output-dir /benchmark-results \
  --phase measured --repeats 3 --budget-usd 24.99

docker compose --profile benchmark run --rm benchmark \
  python -m app.benchmark.cli report --output-dir /benchmark-results
```

## Methodology

The five versioned, immutable JSON fixtures are under
`backend/app/benchmark/fixtures/`; runtime loading fails closed unless `SHA256SUMS.json`
matches the exact fixture set. The canonical full-suite hash is persisted and must match on
resume—even when a changed fixture has not run yet—and every run stores its fixture SHA-256. They cover:
clean/minimal output, deprecated TLS, a vulnerable web admin
app, a versioned service with applicable/distractor CVEs, and a multi-finding attack chain.
All scored hosts use reserved `.test` names, and every expectation is machine-readable.
Authorized live fixture-refresh sources currently include the local Juice Shop service and
`metasploitable3-ub1404.nernet.sh`; capture their scanner output once, review it, then freeze
and hash it rather than mixing changing live scans into a model comparison.

Each selected model first receives one clean **smoke** scenario. Smoke establishes only
compatibility, cost, and latency; it is excluded from quality rankings. Only models with a
successful smoke can enter the measured phase, which runs all five scenarios for the
configured repeats (default 3). Calls are strictly
sequential. Model and scenario/task order is randomized by a recorded fixed seed. The
primary mode disables CVE lookup. `--lookup-cves` exercises the real production tool path
against fixture-frozen search and verification responses, avoiding NVD drift and rate-limit
bias.

The deterministic 100-point automated score is intentionally transparent:

| Component | Points |
|---|---:|
| Production schema/parse reliability | 20 |
| Expected issue precision/recall (declared aliases plus evidence) | 25 |
| Severity distance | 15 |
| Grounding / unsupported-service penalty | 15 |
| CVE precision/recall and forbidden-CVE penalty | 10 |
| Remediation actionability tokens | 10 |
| Required/forbidden attack-chain behavior | 5 |

This is a repeatable triage metric, not a substitute for expert judgment. Complete
`human-review-template.csv` for blinded human grounding, actionability, and clarity review.

## Budget and availability semantics

The CLI rejects caps above the hard maximum of **$25**. Before each request it requires:

```
recorded spend + conservative next-call reserve <= cap
```

The reserve is the greater of `--reserve-usd` (default $1) and a calculation using the live
catalog's prompt/completion rates for up to seven potential calls (four CVE tool rounds plus
three final-report fallback modes), reserving 12k input and an enforced 4k output-token cap
per call. Missing catalog pricing is
a pre-call skip. Missing provider-reported post-call cost is recorded as a failure and the
runner immediately fails closed; it never assumes zero. Provider billing is only known after
a response, so no client can mathematically prevent a single provider charge from exceeding
its estimate. Raise the reserve for unusually costly/custom models. A call is never started
when its reserve does not fit.

At startup the runner downloads and saves the public OpenRouter model/pricing catalog.
Catalog model IDs not present in that live response are skipped and recorded—important
because curated menus can outlive endpoints. Verified additions include
`anthropic/claude-opus-5` and `moonshotai/kimi-k3`. No Qwen 3.8 entry exists because it is
not currently available on OpenRouter; no substitute ID or fabricated price is used.

Resume keys include schema, fixture and prompt hashes, model, phase/repeat, lookup mode,
and seed. Skipped availability checks are retried; paid failures are not repeated implicitly.
JSONL is atomically replaced and fsynced after each attempted call. Incompatible schema
versions are rejected, and an interrupted final JSONL line can be recovered. Paid calls are
never made concurrently.

## Artifacts

All generated files live in `./benchmark-results/` (gitignored):

- `runs.jsonl`: full raw `AnalyzeResponse` plus git/prompt/fixture/run metadata
- `scores.jsonl`: score components and explanations
- `budget.json`: recorded spend and fail-closed/stop reason
- `openrouter-catalog.json`: live public catalog/pricing snapshot
- `report.html`: polished standalone report with embedded Python-rendered SVG charts
- `charts/*.svg`, `charts/*.png`: standalone Matplotlib exports for every visualization
- `summary.json`, `summary.csv`, `human-review-template.csv`
- `EXPORTS.md`: chart format and embedding details

The editorial report includes an executive view, ranked decision matrix, Pareto cost/quality,
quality ranking, token and cost profiles, latency distributions, quality radar, scenario
heatmap, reliability, severity profile, and filtered expandable model output. Every chart is
rendered in Python with Matplotlib and exported as SVG plus 180-DPI PNG; JavaScript is used
only for raw-output filtering. It uses vendor/model **text labels**, not downloaded trademark
assets. The report has no runtime network dependency and opens directly via `file://`.

## Limitations

Model responses remain nondeterministic and providers may ignore the recorded seed. Live
catalog prices/capabilities change, provider cost telemetry can fail, and an automated alias
scorer cannot fully judge exploit reasoning or prose. Frozen CVE mode tests consistent tool
behavior rather than current NVD contents. Python-rendered charts describe the recorded
sample and do not imply statistical significance beyond it. Review raw outputs and human
scores before selecting a production model.
