"""Tests for SMB/SSH modules: NSE parsing + posture finding builders — no network."""

from __future__ import annotations

from app.scanning.context import OpenPort, ScanContext
from app.scanning.modules.smb import SmbModule, build_smb_findings
from app.scanning.modules.ssh import SshModule, build_ssh_findings
from app.scanning.nse import parse_port_scripts

# A trimmed nmap -oX sample with two SMB scripts on port 445.
SMB_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <ports>
   <port protocol="tcp" portid="445">
    <state state="open"/>
    <service name="microsoft-ds"/>
    <script id="smb-protocols" output="dialects: NT LM 0.12 (SMBv1)"/>
    <script id="smb-security-mode" output="message_signing: disabled"/>
   </port>
  </ports>
 </host>
</nmaprun>"""

SSH_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <ports>
   <port protocol="tcp" portid="22">
    <state state="open"/>
    <service name="ssh" product="OpenSSH" version="6.6.1p1"/>
    <script id="ssh2-enum-algos" output="kex: diffie-hellman-group1-sha1 mac: hmac-md5"/>
   </port>
  </ports>
 </host>
</nmaprun>"""


def test_parse_port_scripts_extracts_by_port() -> None:
    scripts = parse_port_scripts(SMB_XML, 445)
    assert set(scripts) == {"smb-protocols", "smb-security-mode"}
    assert "SMBv1" in scripts["smb-protocols"]
    # A port that wasn't scanned yields nothing.
    assert parse_port_scripts(SMB_XML, 22) == {}


def test_parse_port_scripts_tolerates_garbage() -> None:
    assert parse_port_scripts("", 445) == {}
    assert parse_port_scripts("<not-xml", 445) == {}


def test_smb_flags_smbv1_and_signing() -> None:
    scripts = parse_port_scripts(SMB_XML, 445)
    finding = build_smb_findings("10.0.0.5", 445, scripts).findings[0]
    assert finding.module == "smb"
    assert finding.evidence["smbv1_enabled"] is True
    assert finding.evidence["signing_disabled"] is True


def test_ssh_flags_weak_algorithms() -> None:
    scripts = parse_port_scripts(SSH_XML, 22)
    finding = build_ssh_findings("10.0.0.5", 22, scripts, "OpenSSH 6.6.1p1").findings[0]
    assert finding.module == "ssh"
    assert "diffie-hellman-group1-sha1" in finding.evidence["weak_algorithms"]
    assert "hmac-md5" in finding.evidence["weak_algorithms"]
    assert finding.evidence["version"] == "OpenSSH 6.6.1p1"


def test_applies_to_gates_on_discovered_ports() -> None:
    ctx = ScanContext.for_host("scan-1", "10.0.0.5")
    assert SmbModule().applies_to(ctx) is False
    assert SshModule().applies_to(ctx) is False
    ctx.open_ports.append(OpenPort(port=445, protocol="tcp", service="microsoft-ds"))
    ctx.open_ports.append(OpenPort(port=22, protocol="tcp", service="ssh"))
    assert SmbModule().applies_to(ctx) is True
    assert SshModule().applies_to(ctx) is True
