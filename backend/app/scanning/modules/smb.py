"""SMB enumeration via nmap NSE scripts (runs only when SMB is found).

When ``port_scan`` finds an SMB service (139/445), this runs nmap's SMB scripts
to report the dialects offered (flagging the legacy, exploitable SMBv1), the
message-signing posture, and any OS/host details leaked by the service. The
script-output parsing is a pure function so it's unit-testable against recorded
nmap XML without the network.
"""

from __future__ import annotations

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.nse import parse_port_scripts
from app.scanning.runner import run_command
from app.scanning.schema import ModuleResult, NormalizedFinding, ServiceInfo, TargetRef

SMB_SCRIPTS = "smb-protocols,smb-security-mode,smb2-security-mode,smb-os-discovery"
SMB_TIMEOUT = 180.0


def build_smb_findings(host: str, port: int, scripts: dict[str, str]) -> ModuleResult:
    """Summarize SMB posture from nmap script outputs into one finding. Pure; testable."""
    combined = "\n".join(scripts.values()).lower()
    smbv1 = "smbv1" in combined or "nt lm 0.12" in combined
    signing_disabled = "message_signing: disabled" in combined or "signing disabled" in combined
    signing_not_required = "not required" in combined

    evidence = {
        "scripts": scripts,
        "smbv1_enabled": smbv1,
        "signing_disabled": signing_disabled,
        "signing_not_required": signing_not_required,
    }
    finding = NormalizedFinding(
        module=SmbModule.name,
        target=TargetRef(host=host, port=port, protocol="tcp"),
        service=ServiceInfo(name="smb"),
        evidence=evidence,
    )
    return ModuleResult(raw_output={"scripts": scripts}, findings=[finding])


class SmbModule(ScanModule):
    name = "smb"
    requires = ("port_scan",)

    def applies_to(self, ctx: ScanContext) -> bool:
        return bool(ctx.smb_ports())

    async def run(self, ctx: ScanContext) -> ModuleResult:
        raw: dict[str, dict[str, str]] = {}
        findings: list[NormalizedFinding] = []
        for op in ctx.smb_ports():
            result = await run_command(
                ["nmap", "-p", str(op.port), "--script", SMB_SCRIPTS, "-oX", "-", ctx.host],
                timeout=SMB_TIMEOUT,
            )
            scripts = parse_port_scripts(result.stdout, op.port)
            raw[f"{ctx.host}:{op.port}"] = scripts
            findings.extend(build_smb_findings(ctx.host, op.port, scripts).findings)
        return ModuleResult(raw_output={"smb": raw}, findings=findings)
