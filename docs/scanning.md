# Running & testing the scanning engine

Prerequisites: the backend dependencies installed (`pip install -e ".[dev]"` from
`backend/`) and the scanner tools on your `PATH` — see
[Scanner tools](../README.md#scanner-tools) in the root README. **nmap** alone covers
`port_scan`; the web/TLS modules also need WhatWeb, Nikto, and sslyze. The Docker `worker`
image already bundles all of them, so the easiest path is to run scans through the worker
(below). For the architecture and how to add modules, see
[scanning-architecture.md](scanning-architecture.md).

The modules that run for a given target:

| Module | Tool | Runs when |
|--------|------|-----------|
| `port_scan` | nmap | always (the anchor — discovers open ports/services) |
| `dns` | dnspython | target is a domain |
| `subdomain` | crt.sh (httpx) | target is a domain (passive cert-transparency enumeration) |
| `email_security` | dnspython | target is a domain (SPF/DMARC/DKIM posture) |
| `web_fingerprint` | WhatWeb | an HTTP(S) port was found |
| `web_vuln` | Nikto | an HTTP(S) port was found |
| `tls` | sslyze | a TLS port was found |
| `ssh` | nmap NSE | an SSH port (22) was found (KEX/cipher/MAC/host-key audit) |
| `smb` | nmap NSE | an SMB port (139/445) was found (dialects, signing, OS info) |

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

The normal path is the API/UI — register a target and click **Scan** in the web UI, or
`POST /api/targets` then `POST /api/scans` (see [Web UI & API](../README.md#web-ui--api)).
For a quick DB-only test without the API, you can also feed the worker a job by inserting one
row. Open a psql shell (`docker compose exec db psql -U reconai -d reconai`) and run:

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

### Exercising the web modules against Juice Shop

`scanme.nmap.org` is great for `port_scan`/`dns` but has little web surface. To exercise
`web_fingerprint` and `web_vuln` against a real app, compose includes an
[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) container (an intentionally
vulnerable web app) behind the `test` profile:

```bash
docker compose --profile test up -d juiceshop   # starts it on the compose network
docker compose up -d worker
```

Then enqueue a scan whose target host is the service name `juiceshop` (the worker reaches
it at `http://juiceshop:3000`):

```sql
WITH u AS (
  INSERT INTO "user" (id, email, password_hash)
  VALUES (gen_random_uuid(), 'test@example.com', 'not-a-real-hash')
  RETURNING id
), t AS (
  INSERT INTO target (id, user_id, host, auth_proof, is_active)
  SELECT gen_random_uuid(), u.id, 'juiceshop', 'local test container', true FROM u
  RETURNING id, user_id
)
INSERT INTO scan (id, user_id, target_id, status)
SELECT gen_random_uuid(), t.user_id, t.id, 'queued' FROM t;
```

A full run takes a couple of minutes (Nikto dominates). A successful scan yields
`scan_result` rows for `port_scan`, `dns`, `web_fingerprint`, and `web_vuln` (`tls` is
skipped — Juice Shop is HTTP-only). Watch progress with `docker compose logs -f worker`.

### Exercising the tls module

`tls` only runs when a TLS port is found, so the `test` profile also includes a `tls-target`
container — an nginx HTTPS server with a self-signed cert that intentionally enables
deprecated TLS versions (lab use only) so the module has weak protocols to flag:

```bash
docker compose --profile test up -d tls-target worker
```

Enqueue a scan with target host `tls-target` (same SQL as above, swapping the host), and the
`tls` finding's evidence will list `supported_protocols`, the `deprecated_protocols` it
flagged (TLS 1.0 / 1.1), and a short `certificate` summary. Because 443 is also a web port,
`web_fingerprint` and `web_vuln` run against it over HTTPS too.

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
