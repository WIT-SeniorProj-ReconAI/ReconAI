"""Web stack fingerprinting via WhatWeb (design doc §2).

Runs WhatWeb against each discovered HTTP(S) endpoint and records the detected
server, framework, CMS, and JS libraries. Requires ``port_scan`` to have found
the open web ports first. The JSON parsing is a pure function so it can be
unit-tested against recorded WhatWeb output.
"""

from __future__ import annotations

import json
from typing import Any, cast

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.runner import run_tool_to_file
from app.scanning.schema import ModuleResult, NormalizedFinding, ServiceInfo, TargetRef


def _plugin_values(info: Any) -> list[str]:
    """Flatten a WhatWeb plugin's string/version/module fields into a value list."""
    values: list[str] = []
    if not hasattr(info, "get"):
        return values
    for key in ("string", "version", "module", "account"):
        items: list[Any] = info.get(key) or []
        values.extend(str(value) for value in items)
    return values


def parse_whatweb_json(text: str, host: str, port: int, protocol: str) -> list[NormalizedFinding]:
    """Parse WhatWeb ``--log-json`` output into findings. Pure; fixture-testable."""
    text = text.strip()
    if not text:
        return []
    try:
        parsed = cast("list[Any] | dict[str, Any]", json.loads(text))
    except json.JSONDecodeError:
        return []
    entries = parsed if isinstance(parsed, list) else [parsed]

    findings: list[NormalizedFinding] = []
    for entry in entries:
        plugins: dict[str, Any] = entry.get("plugins") or {}
        detected = {name: _plugin_values(info) for name, info in plugins.items()}
        server = detected.get("HTTPServer") or []
        powered = detected.get("X-Powered-By") or []
        findings.append(
            NormalizedFinding(
                module=WebFingerprintModule.name,
                target=TargetRef(host=host, port=port, protocol=protocol),
                service=ServiceInfo(
                    name=server[0] if server else None,
                    banner=", ".join(server + powered) or None,
                ),
                evidence={
                    "url": entry.get("target"),
                    "http_status": entry.get("http_status"),
                    "plugins": detected,
                },
            )
        )
    return findings


class WebFingerprintModule(ScanModule):
    name = "web_fingerprint"
    requires = ("port_scan",)

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.http_ports())

    async def run(self, ctx: ScanContext) -> ModuleResult:
        raw: dict[str, str] = {}
        findings: list[NormalizedFinding] = []
        for op in ctx.http_ports():
            url = op.url(ctx.host)
            text, _ = await run_tool_to_file(
                lambda path, url=url: [
                    "whatweb",
                    "--color=never",
                    "--no-errors",
                    f"--log-json={path}",
                    url,
                ],
                timeout=120,
            )
            raw[url] = text
            findings.extend(parse_whatweb_json(text, ctx.host, op.port, op.protocol))
        return ModuleResult(raw_output={"whatweb": raw}, findings=findings)
