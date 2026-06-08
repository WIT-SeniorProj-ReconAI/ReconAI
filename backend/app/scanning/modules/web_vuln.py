"""Web server vulnerability scanning via Nikto (design doc §2).

Runs Nikto against each discovered HTTP(S) endpoint and emits one finding per
reported issue (dangerous files, misconfigurations, outdated components).
Requires ``port_scan`` to have found the open web ports first. The JSON parsing
is a pure function so it can be unit-tested against recorded Nikto output.
"""

from __future__ import annotations

import json
from typing import Any, cast

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.runner import run_tool_to_file
from app.scanning.schema import ModuleResult, NormalizedFinding, TargetRef

# Cap each Nikto run so a slow target can't stall the pipeline (the subprocess
# timeout below is the hard backstop; -maxtime is Nikto's own soft limit).
NIKTO_MAXTIME = "120s"
NIKTO_TIMEOUT = 180.0


def parse_nikto_json(text: str, host: str, port: int, protocol: str) -> list[NormalizedFinding]:
    """Parse Nikto ``-Format json`` output into findings. Pure; fixture-testable."""
    text = text.strip()
    if not text:
        return []
    try:
        parsed = cast("list[Any] | dict[str, Any]", json.loads(text))
    except json.JSONDecodeError:
        return []
    # Nikto emits either a single host object or a list of them depending on version.
    hosts = parsed if isinstance(parsed, list) else [parsed]

    findings: list[NormalizedFinding] = []
    for host_report in hosts:
        vulnerabilities: list[Any] = host_report.get("vulnerabilities") or []
        for vuln in vulnerabilities:
            findings.append(
                NormalizedFinding(
                    module=WebVulnModule.name,
                    target=TargetRef(host=host, port=port, protocol=protocol),
                    evidence={
                        "id": vuln.get("id"),
                        "method": vuln.get("method"),
                        "url": vuln.get("url"),
                        "message": vuln.get("msg"),
                        "osvdb": vuln.get("OSVDB"),
                        "references": vuln.get("references"),
                    },
                )
            )
    return findings


class WebVulnModule(ScanModule):
    name = "web_vuln"
    requires = ("port_scan",)

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.http_ports())

    async def run(self, ctx: ScanContext) -> ModuleResult:
        raw: dict[str, str] = {}
        findings: list[NormalizedFinding] = []
        for op in ctx.http_ports():
            text, _ = await run_tool_to_file(
                lambda path, op=op: [
                    "nikto",
                    "-h",
                    ctx.host,
                    "-p",
                    str(op.port),
                    *(["-ssl"] if op.is_tls else []),
                    "-Format",
                    "json",
                    "-output",
                    path,
                    "-nointeractive",
                    "-maxtime",
                    NIKTO_MAXTIME,
                ],
                timeout=NIKTO_TIMEOUT,
            )
            raw[f"{ctx.host}:{op.port}"] = text
            findings.extend(parse_nikto_json(text, ctx.host, op.port, op.protocol))
        return ModuleResult(raw_output={"nikto": raw}, findings=findings)
