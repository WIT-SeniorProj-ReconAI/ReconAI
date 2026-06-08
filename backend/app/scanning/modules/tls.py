"""TLS configuration analysis via sslyze (design doc §2).

Runs sslyze against each discovered TLS port and reports which protocol
versions are accepted (flagging deprecated ones) plus a short certificate
summary. sslyze is a Python tool invoked as a subprocess (``python -m sslyze``)
so its heavy dependency tree stays out of the codebase; its JSON output is
parsed by a pure function that can be unit-tested against a recorded fixture.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from typing import Any

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.runner import ToolNotInstalledError, run_tool_to_file
from app.scanning.schema import ModuleResult, NormalizedFinding, ServiceInfo, TargetRef

# sslyze scan_result keys → human label for each protocol version.
_PROTOCOL_KEYS = {
    "ssl_2_0_cipher_suites": "SSL 2.0",
    "ssl_3_0_cipher_suites": "SSL 3.0",
    "tls_1_0_cipher_suites": "TLS 1.0",
    "tls_1_1_cipher_suites": "TLS 1.1",
    "tls_1_2_cipher_suites": "TLS 1.2",
    "tls_1_3_cipher_suites": "TLS 1.3",
}
_DEPRECATED = {"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    """``dict.get`` that tolerates non-dicts, for traversing loosely-typed JSON."""
    return obj.get(key, default) if hasattr(obj, "get") else default


def _certificate_summary(scan_result: dict[str, Any]) -> dict[str, Any] | None:
    result = _get(_get(scan_result, "certificate_info"), "result")
    deployments: list[Any] = _get(result, "certificate_deployments") or []
    if not deployments:
        return None
    chain: list[Any] = _get(deployments[0], "received_certificate_chain") or []
    if not chain:
        return None
    leaf = chain[0]
    subject: Any = _get(leaf, "subject")
    if hasattr(subject, "get"):  # sslyze v6 nests subject as an object
        subject = _get(subject, "rfc4514_string")
    return {
        "subject": subject,
        "not_valid_after": _get(leaf, "not_valid_after"),
        "not_valid_before": _get(leaf, "not_valid_before"),
    }


def parse_sslyze_json(text: str, host: str, port: int) -> list[NormalizedFinding]:
    """Parse sslyze ``--json_out`` output into findings. Pure; fixture-testable."""
    text = text.strip()
    if not text:
        return []
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError:
        return []

    findings: list[NormalizedFinding] = []
    servers: list[Any] = data.get("server_scan_results") or []
    for server in servers:
        scan_result: dict[str, Any] = server.get("scan_result") or {}
        supported = [
            label
            for key, label in _PROTOCOL_KEYS.items()
            if _get(_get(_get(scan_result, key), "result"), "accepted_cipher_suites")
        ]
        location: dict[str, Any] = _get(server, "server_location") or {}
        findings.append(
            NormalizedFinding(
                module=TlsModule.name,
                target=TargetRef(
                    host=location.get("hostname") or host,
                    port=location.get("port") or port,
                    protocol="tcp",
                ),
                service=ServiceInfo(name="tls"),
                evidence={
                    "supported_protocols": supported,
                    "deprecated_protocols": [p for p in supported if p in _DEPRECATED],
                    "certificate": _certificate_summary(scan_result),
                },
            )
        )
    return findings


class TlsModule(ScanModule):
    name = "tls"
    requires = ("port_scan",)

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.tls_ports())

    async def run(self, ctx: ScanContext) -> ModuleResult:
        if importlib.util.find_spec("sslyze") is None:
            raise ToolNotInstalledError("sslyze")

        raw: dict[str, str] = {}
        findings: list[NormalizedFinding] = []
        for op in ctx.tls_ports():
            target = f"{ctx.host}:{op.port}"
            text, _ = await run_tool_to_file(
                lambda path, target=target: [
                    sys.executable,
                    "-m",
                    "sslyze",
                    "--quiet",
                    f"--json_out={path}",
                    target,
                ],
                timeout=180,
            )
            raw[target] = text
            findings.extend(parse_sslyze_json(text, ctx.host, op.port))
        return ModuleResult(raw_output={"sslyze": raw}, findings=findings)
