# ReconAI

An AI-powered penetration-testing assistant that automates the reconnaissance and
assessment phases of a server audit and turns raw scan output into a prioritized,
plain-English vulnerability report.

> **Authorization only.** ReconAI is designed to scan only targets that have been
> pre-registered with explicit proof of authorization.

This repo contains the project structure, the database models, a runnable skeleton, the
**modular scanning engine** (see [Scanning engine](#scanning-engine)), an
**AI-analysis layer** that turns raw scan output into a prioritized report via OpenRouter,
and a **Phase 4 report exporter** that renders the persisted analysis to stable web and
PDF outputs (see [Web UI & API](#web-ui--api)). A DB-free, budget-capped model benchmark
is documented in [docs/model-benchmarking.md](docs/model-benchmarking.md).

## Stack

| Layer | Technology |
|-------|------------|
| Frontend | React 18, TypeScript, Vite, Tailwind |
| Backend | Python 3.12, FastAPI |
| ORM / migrations | SQLAlchemy 2.0 (async) + Alembic |
| Database | PostgreSQL 16 (JSONB) |

```
ReconAI/
├─ backend/    FastAPI app, ORM models (app/models/), Alembic migrations
├─ frontend/   React + TypeScript + Tailwind SPA
└─ docker-compose.yml
```

## Quickstart (full stack in Docker)

Runs everything — DB, backend, frontend — in containers. Good for a one-shot
"does it all wire up" check or a demo, but not the recommended day-to-day dev loop
(see below).

```bash
cp .env.example .env
docker compose up --build
```

- Backend: http://localhost:8000 (docs at `/docs`, health at `/health`)
- Frontend: http://localhost:5173

## Local development (recommended)

Run **Postgres in Docker** and the **app code natively**. You get hot reload that
actually works (uvicorn `--reload`, Vite HMR), and your editor's LSP/debugger/tests
run directly against `.venv` and `node_modules` — while the database still matches
production exactly.

### 1. Start Postgres only

```bash
cp .env.example .env          # first time only
docker compose up -d db       # starts just the db service, detached
docker compose ps             # STATUS should read "healthy"
```

This creates the `reconai_pgdata` named volume, so your data survives restarts. The
container publishes port `5432` on localhost.

DB lifecycle:

```bash
docker compose stop db        # pause (keeps data)
docker compose start db       # resume
docker compose down           # remove container, KEEP data
docker compose down -v        # remove container AND wipe all data
```

### 2. Backend (native)

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head          # create the tables in the Dockerized Postgres
uvicorn app.main:app --reload
```

The default `DATABASE_URL` already points at the Dockerized Postgres on
`localhost:5432`, so there's nothing to configure.

> **Host gotcha:** for the **native** backend the DB host is `localhost`. The
> `backend` *container* in `docker-compose.yml` instead talks to `db` (the compose
> service name) — that's why the compose file overrides `DATABASE_URL` to `@db:5432`.
> You only use the `localhost` form for native dev.

### 3. Frontend (native)

```bash
cd frontend
npm install
npm run dev
```

## Database

Seven tables cover the lifecycle of a scan — `user`, `target`, `scan`, `scan_result`,
`finding`, `report`, `cve_cache` — defined in `backend/app/models/`. Raw scanner output
and per-finding evidence live in JSONB columns.

```bash
cd backend
alembic revision --autogenerate -m "describe change"   # create a migration
alembic upgrade head                                    # apply
```

Reset to a clean database (drop everything, re-migrate):

```bash
docker compose down -v && docker compose up -d db       # wait for "healthy"
cd backend && alembic upgrade head
```

Open a psql shell inside the container:

```bash
docker compose exec db psql -U reconai -d reconai
```

## Web UI & API

A deliberately minimal slice to register a target, queue a scan, and read back the raw
per-module output — a foundation to extend. `docker compose up` runs the whole stack (db,
backend, **worker**, frontend); open the UI at <http://localhost:5173>. Register a target,
click **Scan**, and the queued scan's raw results appear as the worker completes it.

The API (backend at <http://localhost:8000>, interactive docs at `/docs`):

| Method & path | Purpose |
|---------------|---------|
| `POST /api/targets` | Register a host (`host`, `auth_proof`) as a scan target |
| `GET /api/targets` | List registered targets |
| `POST /api/scans` | Queue a scan (`target_id`) — the worker picks it up |
| `GET /api/scans` | List scans with status |
| `GET /api/scans/{id}` | One scan |
| `GET /api/scans/{id}/results` | Raw per-module output for a scan |
| `GET /api/models` | Model menu for the analysis dropdown |
| `POST /api/scans/{id}/analyze` | Run an AI analysis of a scan (`model`), blocking |
| `GET /api/scans/{id}/analyze/stream` | Run an analysis and stream tokens live over SSE |
| `GET /api/scans/{id}/analysis` | The persisted analysis for a scan (if any) + its status |
| `GET /api/scans/{id}/report` | Stable browser-rendered vulnerability report |
| `GET /api/scans/{id}/report.pdf` | PDF export of the same report template |

`GET /api/scans` and `GET /api/scans/{id}` also report live progress (`modules_done` /
`modules_total`) and the AI-analysis lifecycle (`analysis_status`).

> **No auth yet.** Authentication (JWT + per-target ownership, design doc §2) isn't built
> yet, so the API runs as a single placeholder user — see `backend/app/api/deps.py`. This is
> the seam to replace when the login flow lands.

### AI analysis

The design doc's §3 analysis layer: it sends a completed scan's findings to a model and gets
back a prioritized, plain-English report (summary, severity-ranked findings with
remediations, CVEs, and attack chains).

**Auto-triggered + streamed.** When a scan completes, analysis runs automatically — the
worker analyzes it headlessly and **persists** the report (to the `report`/`finding`
tables), and if you're watching the scan in the UI it **streams live** token-by-token over
SSE (with a progress/"generating" indicator). An atomic claim (`scan.analysis_status`)
ensures the model runs at most once per scan. You can also re-run it live from the UI.

**Stable web + PDF reports (§7).** Once an analysis is persisted, the Phase 4 report
generator renders it from one Jinja2 template at `/api/scans/{id}/report` and exports the
same template through WeasyPrint at `/api/scans/{id}/report.pdf`. The UI shows both
actions beside completed analyses.

**CVE lookup + validation (§4).** With "Look up CVEs" on, the model is given a `search_cves`
tool backed by the live **NVD** and looks up real CVEs for the detected services. Either way,
every CVE the model cites is then re-checked against the NVD — verified ones show **✓ NVD**,
fabricated ones **✗ not in NVD** — so a hallucinated CVE id can't slip into a report.
Verified CVEs are cached in the `cve_cache` table (cross-run, not just per-process), and any
that are in the **CISA KEV** catalog (actively exploited) get a **⚡ KEV** badge. NVD
rate-limits anonymous use (5 req/30s); set an optional `NVD_API_KEY` for headroom.

Models are reached through **[OpenRouter](https://openrouter.ai)** (one OpenAI-compatible
API for many models), so swapping models is just changing a string — handy for comparing
them. Set a key to enable it:

```bash
# in .env (root) — get one at https://openrouter.ai/keys
OPENROUTER_API_KEY=sk-or-...
```

Without a key the rest of the app works and `/analyze` returns 503 (and the worker just
skips the auto-analysis). The model menu lives in `backend/app/analysis/catalog.py` (default
**GPT-4.1 Mini**); the prompt (a senior-pentester role with a strict "never fabricate CVEs"
rule and a fixed JSON shape) is in `backend/app/analysis/prompt.py`. The backend first asks
OpenRouter for a strict structured output using the report JSON Schema and routes only to
providers that support required parameters; if a selected model/provider rejects that mode,
it falls back to the older JSON-object/repair path so arbitrary OpenRouter model IDs still
work. Each analysis records token usage and (when OpenRouter reports it) the USD cost of the
run.

Queued scans are only processed while the **worker** is running (it's part of
`docker compose up`; for native dev see [docs/scanning.md](docs/scanning.md)).

## Scanning engine

A **modular reconnaissance pipeline**: each recon step is a self-contained module (a thin
wrapper around a battle-tested tool) that emits findings against one normalized JSON
schema. A worker pulls queued scans from PostgreSQL and runs the pipeline. The code lives
in `backend/app/scanning/` (engine) and `backend/app/worker/` (job runner).

> **Authorization only.** Only scan hosts you own or are explicitly authorized to scan.

### Scanner tools

The modules shell out to real scanner binaries; a module whose tool is missing is skipped
gracefully, so the pipeline still runs. The current modules use **nmap** (`port_scan`, plus
NSE-script `ssh` and `smb` audits), **WhatWeb** (`web_fingerprint`), **Nikto** (`web_vuln`),
and **sslyze** (`tls`). The DNS-based modules (`dns`, `email_security` for SPF/DMARC/DKIM)
use the bundled `dnspython`, and `subdomain` does passive enumeration via crt.sh (no tool
needed). See [docs/scanning.md](docs/scanning.md) for the full module list and when each runs.

The **Docker `worker` image ships with all of these preinstalled** (and the raw-socket
capability nmap needs) — so running scans via Docker needs nothing extra. Install the tools
locally only if you want to run the web/TLS modules natively; **nmap alone** is enough for
`port_scan`:

```bash
sudo apt-get install -y nmap            # Linux (Debian/Ubuntu)
winget install Insecure.Nmap            # Windows (or: choco install nmap)
```

On Windows you can instead run the installer from <https://nmap.org/download.html> (install
the bundled **Npcap**). A SYN scan needs raw-socket privileges — run as Administrator on
Windows, or as root / `setcap` on Linux; otherwise nmap falls back to a TCP connect scan.

Verify with `nmap --version`.

### Running & testing

See **[docs/scanning.md](docs/scanning.md)** for how to run a scan (the dev CLI and the
worker, native and via Docker) and how to run the tests. For the engine's architecture and
how to add a new module, see **[docs/scanning-architecture.md](docs/scanning-architecture.md)**.
