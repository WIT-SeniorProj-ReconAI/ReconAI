"""Port & service scan via nmap — the ground-truth anchor module (design doc §2).

nmap is treated as the authoritative source for open ports, detected services,
and version banners. This module runs ``nmap -sV`` with XML output, parses it
into normalized findings, and records every open port on the context so the
web/TLS modules downstream know where to look.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from app.scanning.base import ScanModule
from app.scanning.context import OpenPort, ScanContext
from app.scanning.runner import run_command
from app.scanning.schema import ModuleResult, NormalizedFinding, ServiceInfo, TargetRef

# -sV: service/version detection. -T4: faster timing. --top-ports 1000: a sane
# default breadth. -oX -: emit XML to stdout so we parse a stable format.
NMAP_ARGS = ["-sV", "-T4", "--top-ports", "1000", "-oX", "-"]
NMAP_TIMEOUT = 600.0


def _service_info(service_el: ET.Element | None) -> ServiceInfo:
    if service_el is None:
        return ServiceInfo()
    version = " ".join(
        part
        for key in ("product", "version", "extrainfo")
        if (part := service_el.get(key))
    )
    return ServiceInfo(
        name=service_el.get("name"),
        version=version or None,
        banner=service_el.get("servicefp"),
    )


def parse_nmap_xml(xml_text: str, ctx: ScanContext) -> ModuleResult:
    """Parse nmap ``-oX`` output into findings, recording open ports on ``ctx``.

    Kept separate from :meth:`PortScanModule.run` so it can be unit-tested
    against recorded fixtures without invoking nmap or the network.
    """
    findings: list[NormalizedFinding] = []
    root = ET.fromstring(xml_text)

    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        host = addr_el.get("addr") if addr_el is not None else ctx.host
        ports_el = host_el.find("ports")
        if ports_el is None:
            continue

        for port_el in ports_el.findall("port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue

            port = int(port_el.get("portid", 0))
            protocol = port_el.get("protocol", "tcp")
            service_el = port_el.find("service")
            service = _service_info(service_el)

            ctx.open_ports.append(
                OpenPort(
                    port=port,
                    protocol=protocol,
                    service=service.name,
                    version=service.version,
                    banner=service.banner,
                )
            )
            findings.append(
                NormalizedFinding(
                    module=PortScanModule.name,
                    target=TargetRef(host=host or ctx.host, port=port, protocol=protocol),
                    service=service,
                    evidence={
                        "state": "open",
                        "reason": state_el.get("reason"),
                        "method": service_el.get("method") if service_el is not None else None,
                    },
                )
            )

    return ModuleResult(raw_output={"xml": xml_text}, findings=findings)


class PortScanModule(ScanModule):
    name = "port_scan"

    async def run(self, ctx: ScanContext) -> ModuleResult:
        result = await run_command(["nmap", *NMAP_ARGS, ctx.host], timeout=NMAP_TIMEOUT)
        return parse_nmap_xml(result.stdout, ctx)
