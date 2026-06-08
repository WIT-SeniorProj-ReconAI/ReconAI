"""Parser tests for the nmap port_scan module — fixture-driven, no nmap/network."""

from __future__ import annotations

from app.scanning.context import ScanContext
from app.scanning.modules.port_scan import parse_nmap_xml

# Trimmed but representative `nmap -sV -oX -` output: two open ports (ssh, http)
# and one closed port that must be ignored.
NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="7.4" method="probed"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.7" method="probed"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="closed" reason="reset"/>
        <service name="telnet"/>
      </port>
    </ports>
  </host>
</nmaprun>"""


def test_parses_only_open_ports() -> None:
    ctx = ScanContext.for_host("scan-1", "10.0.0.5")
    result = parse_nmap_xml(NMAP_XML, ctx)

    assert {f.target.port for f in result.findings} == {22, 80}
    assert {p.port for p in ctx.open_ports} == {22, 80}


def test_extracts_service_and_version() -> None:
    ctx = ScanContext.for_host("scan-1", "10.0.0.5")
    result = parse_nmap_xml(NMAP_XML, ctx)

    ssh = next(f for f in result.findings if f.target.port == 22)
    assert ssh.module == "port_scan"
    assert ssh.service.name == "ssh"
    assert ssh.service.version == "OpenSSH 7.4"
    assert ssh.target.host == "10.0.0.5"
    assert ssh.evidence["state"] == "open"
    assert ssh.evidence["reason"] == "syn-ack"


def test_context_marks_http_port() -> None:
    ctx = ScanContext.for_host("scan-1", "10.0.0.5")
    parse_nmap_xml(NMAP_XML, ctx)

    http_ports = {p.port for p in ctx.http_ports()}
    assert http_ports == {80}


def test_raw_output_preserves_xml() -> None:
    ctx = ScanContext.for_host("scan-1", "10.0.0.5")
    result = parse_nmap_xml(NMAP_XML, ctx)
    assert result.raw_output["xml"] == NMAP_XML


def test_empty_scan_yields_no_findings() -> None:
    ctx = ScanContext.for_host("scan-1", "10.0.0.5")
    result = parse_nmap_xml('<?xml version="1.0"?><nmaprun></nmaprun>', ctx)
    assert result.findings == []
    assert ctx.open_ports == []
