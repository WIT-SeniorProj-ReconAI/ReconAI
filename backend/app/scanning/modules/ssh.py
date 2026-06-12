"""SSH algorithm audit via nmap NSE scripts (runs only when SSH is found).

When ``port_scan`` finds an SSH service (22), this enumerates the key-exchange,
host-key, cipher, and MAC algorithms the server offers (``ssh2-enum-algos``) and
its host keys (``ssh-hostkey``), flagging algorithms that are deprecated or
known-weak. The weak-algorithm detection is a pure function, unit-testable
against recorded nmap output.
"""

from __future__ import annotations

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.nse import parse_port_scripts
from app.scanning.runner import run_command
from app.scanning.schema import ModuleResult, NormalizedFinding, ServiceInfo, TargetRef

SSH_SCRIPTS = "ssh2-enum-algos,ssh-hostkey"
SSH_TIMEOUT = 120.0

# Deprecated / known-weak SSH algorithms worth surfacing (lowercased substrings).
WEAK_ALGORITHMS = (
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "ssh-rsa",  # RSA with SHA-1 signatures
    "ssh-dss",
    "arcfour",
    "3des-cbc",
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "blowfish-cbc",
    "cast128-cbc",
    "hmac-md5",
    "hmac-sha1",
    "umac-64",
    "none",
)


def build_ssh_findings(
    host: str, port: int, scripts: dict[str, str], version: str | None
) -> ModuleResult:
    """Summarize SSH algorithm posture into one finding. Pure; testable."""
    algos_text = scripts.get("ssh2-enum-algos", "").lower()
    weak = sorted({alg for alg in WEAK_ALGORITHMS if alg in algos_text})

    evidence = {
        "scripts": scripts,
        "weak_algorithms": weak,
        "version": version,
    }
    finding = NormalizedFinding(
        module=SshModule.name,
        target=TargetRef(host=host, port=port, protocol="tcp"),
        service=ServiceInfo(name="ssh", version=version),
        evidence=evidence,
    )
    return ModuleResult(raw_output={"scripts": scripts}, findings=[finding])


class SshModule(ScanModule):
    name = "ssh"
    requires = ("port_scan",)

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.ssh_ports())

    async def run(self, ctx: ScanContext) -> ModuleResult:
        raw: dict[str, dict[str, str]] = {}
        findings: list[NormalizedFinding] = []
        for op in ctx.ssh_ports():
            result = await run_command(
                ["nmap", "-p", str(op.port), "--script", SSH_SCRIPTS, "-oX", "-", ctx.host],
                timeout=SSH_TIMEOUT,
            )
            scripts = parse_port_scripts(result.stdout, op.port)
            raw[f"{ctx.host}:{op.port}"] = scripts
            findings.extend(build_ssh_findings(ctx.host, op.port, scripts, op.version).findings)
        return ModuleResult(raw_output={"ssh": raw}, findings=findings)
