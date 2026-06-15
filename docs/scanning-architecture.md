# Scanning engine — architecture & extending

A modular reconnaissance pipeline (design doc §2, §4). Each recon step is a **module** —
a thin wrapper around a battle-tested tool — that emits findings against one normalized
JSON schema. The pipeline orders modules by their dependencies, runs the ones that apply
to the target, and isolates failures. The worker (`backend/app/worker/`) persists the
results.

To install the scanner tools and run/test the engine, see
[scanning.md](scanning.md). This document is for people working *on* the engine. All paths
below are relative to `backend/app/scanning/` unless noted.

## Layout

| File | Responsibility |
|------|----------------|
| `schema.py` | The normalized finding schema (`NormalizedFinding`, `TargetRef`, `ServiceInfo`) and `ModuleResult`. Every module speaks this. |
| `base.py` | The `ScanModule` abstract base class — the contract every module implements. |
| `context.py` | `ScanContext`: per-scan state shared across modules (discovered open ports, host/domain info). How modules cooperate. |
| `runner.py` | `run_command` (subprocess execution, timeouts, "tool not installed" handling) and `run_tool_to_file` (for tools that only write structured output to a file, e.g. whatweb/nikto/sslyze). |
| `pipeline.py` | `order_modules` (topological sort), `iter_pipeline` (yields each module's result as it finishes — for incremental persistence + progress), and `run_pipeline` (collector over it). All filter by `applies_to`, run, and isolate failures. |
| `registry.py` | `all_modules()` — the set of modules the pipeline runs. |
| `nse.py` | `parse_port_scripts` — shared parser for nmap NSE script output (used by `ssh`, `smb`). |
| `modules/` | The modules themselves (`port_scan`, `dns`, `subdomain`, `email_security`, `web_fingerprint`, `web_vuln`, `tls`, `ssh`, `smb`). `modules/__init__.py` holds `BUILTIN_MODULES`. |
| `cli.py` | `python -m app.scanning.cli <host>` — run the pipeline without a database. |

## How it fits together

1. The worker builds a `ScanContext` for the target and iterates `iter_pipeline(ctx, all_modules())`.
2. `iter_pipeline` topologically sorts modules by their declared `requires`, then for each
   one checks `applies_to(ctx)` and calls `run(ctx)`, **yielding** each result as it finishes.
3. A module does its work, **mutates `ctx`** with anything downstream modules need (e.g.
   `port_scan` appends discovered `OpenPort`s), and returns a `ModuleResult` (raw tool dump
   + normalized findings).
4. The worker writes one `scan_result` row **as each module completes** (so results stream
   into the UI) and updates `scan.modules_done` / `modules_total` for the progress bar:
   `raw_output = {"raw": <tool dump>, "findings": [<normalized finding>, …]}`. When the scan
   finishes it auto-triggers the AI analysis (see the root README).

Modules never call each other. They coordinate **only** through `ScanContext`: `port_scan`
records open ports; web/TLS modules read `ctx.http_ports()` / `ctx.tls_ports()` in their
`applies_to`/`run` to decide whether and where to run. This keeps the pipeline ignorant of
what any module actually does.

### Failure isolation

The pipeline never lets one module sink the scan:

- Tool missing (`ToolNotInstalledError`) → recorded with `raw_output["status"] == "skipped"`.
- Any other exception → recorded with `raw_output["status"] == "error"` (plus `error` /
  `error_type`), and the pipeline continues with the next module.

## Adding a module

Say you're adding a DNS lookup module.

**1. Create `modules/dns.py`:**

```python
from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.schema import ModuleResult, NormalizedFinding, TargetRef


class DnsModule(ScanModule):
    name = "dns"                       # stored verbatim in scan_result.module
    requires = ()                      # names of modules that must run first

    def applies_to(self, ctx: ScanContext) -> bool:
        return ctx.is_domain           # only meaningful for domain targets

    async def run(self, ctx: ScanContext) -> ModuleResult:
        # ... do the lookup (a Python lib, or runner.run_command for a CLI tool) ...
        findings = [
            NormalizedFinding(
                module=self.name,
                target=TargetRef(host=ctx.host),
                evidence={"records": ...},
            )
        ]
        return ModuleResult(raw_output={"records": ...}, findings=findings)
```

**2. Register it** in `modules/__init__.py`:

```python
from app.scanning.modules.dns import DnsModule

BUILTIN_MODULES: list[ScanModule] = [
    PortScanModule(),
    DnsModule(),
]
```

That's it — the pipeline discovers it, orders it by `requires`, and runs it whenever
`applies_to` is true.

### Conventions

- **`name`** is a stable identifier (also the `scan_result.module` value). Keep it
  `snake_case` and aligned with the design-doc module names: `port_scan`, `service_enum`,
  `web_vuln`, `tls`, `osint`, …
- **Shell out via `runner.run_command`**, not `subprocess` directly, so timeouts and
  missing-tool handling stay uniform. Raise nothing special for a missing tool — the runner
  raises `ToolNotInstalledError` and the pipeline turns it into a clean skip.
- **Mutate `ctx`** for anything a later module needs; **return** everything for persistence.
- **Make the parser a plain function** (like `parse_nmap_xml`, `parse_whatweb_json`)
  separate from `run`, so it can be unit-tested against a recorded fixture without the tool
  or the network. See `backend/tests/test_port_scan.py` and friends.
- **Parsing loosely-typed JSON under pyright strict:** annotate the `json.loads` boundary
  (`cast("list[Any] | dict[str, Any]", ...)`), annotate collections pulled out with
  `or []`/`or {}` (the empty literal is otherwise `Unknown`), and traverse with an
  `_get(obj, key) -> Any` helper rather than chained `.get()` on `Any`. See `tls.py`.
- If your module depends on another's output, declare it: `requires = ("port_scan",)`.

## Modules

Implemented: `port_scan` (nmap), `dns` (dnspython), `subdomain` (crt.sh via httpx),
`email_security` (dnspython — SPF/DMARC/DKIM), `web_fingerprint` (WhatWeb), `web_vuln`
(Nikto), `tls` (sslyze), `ssh` (nmap NSE), `smb` (nmap NSE). The CLI tools are installed in
`backend/Dockerfile.worker`.

Still planned (design doc §2): `osint` (Shodan, optional — deferred on cost).
