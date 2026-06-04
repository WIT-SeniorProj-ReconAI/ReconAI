# Running & testing the scanning engine

Prerequisites: the backend dependencies installed (`pip install -e ".[dev]"` from
`backend/`) and **nmap** on your `PATH` — see the
[Scanning engine](../README.md#scanning-engine) section of the root README for installing
nmap on Linux/Windows. For the architecture and how to add modules, see
[scanning-architecture.md](scanning-architecture.md).

> **Authorization only.** Only scan hosts you own or are explicitly authorized to scan.
> `scanme.nmap.org` is provided by the Nmap project for testing and is used below.

Activate the virtualenv first:

```bash
source .venv/bin/activate        # Linux / macOS
```

```powershell
.venv\Scripts\Activate.ps1       # Windows (PowerShell)
```

## Run a scan directly (dev CLI — no database)

The fastest way to exercise the engine: it runs the full pipeline against one host and
prints the normalized findings as JSON.

```bash
cd backend
python -m app.scanning.cli scanme.nmap.org      # add -v for debug logging
```

## Run the worker (the real queue path)

The worker claims `queued` scans from the `scan` table (`SELECT … FOR UPDATE SKIP LOCKED`),
runs the pipeline, writes one `scan_result` row per module, and marks the scan
`completed` / `failed`. It needs the database up and migrated.

**Native** (venv active, Postgres running per the README's
[Local development](../README.md#local-development-recommended) section):

```bash
cd backend
alembic upgrade head            # first time / after model changes
python -m app.worker.worker     # polls for queued scans; Ctrl+C to stop
```

**Docker** (image ships with nmap and `NET_RAW`):

```bash
docker compose up -d db         # wait for "healthy"
docker compose up worker        # add --build the first time / after dep changes
```

### Enqueue a test scan

There's no scan-submission API endpoint yet (that arrives with the frontend/API phase), so
feed the worker a job by inserting one row. Open a psql shell
(`docker compose exec db psql -U reconai -d reconai`) and run:

```sql
-- Creates a demo user, an authorized target, and a queued scan in one shot.
WITH u AS (
  INSERT INTO "user" (id, email, password_hash)
  VALUES (gen_random_uuid(), 'demo@example.com', 'not-a-real-hash')
  RETURNING id
), t AS (
  INSERT INTO target (id, user_id, host, auth_proof, is_active)
  SELECT gen_random_uuid(), u.id, 'scanme.nmap.org', 'demo authorization', true FROM u
  RETURNING id, user_id
)
INSERT INTO scan (id, user_id, target_id, status)
SELECT gen_random_uuid(), t.user_id, t.id, 'queued' FROM t;
```

The running worker picks it up within a few seconds. Inspect the results:

```sql
SELECT status, started_at, completed_at FROM scan ORDER BY started_at DESC LIMIT 1;
SELECT module, jsonb_array_length(raw_output->'findings') AS findings FROM scan_result;
```

## Tests, lint, type-check

The engine tests are fixture-driven — they parse recorded nmap output and exercise the
pipeline with fake modules, so they need **neither the scanner tools nor the network** and
run identically on Linux and Windows:

```bash
cd backend
pytest                                  # whole suite
pytest tests/test_pipeline.py -v        # just the pipeline
ruff check app tests                    # lint
npx pyright app tests                   # type-check (Node required; Pyright powers Pylance)
```
