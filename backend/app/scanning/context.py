"""Mutable state threaded through one scan's module pipeline.

The context is how modules cooperate without the pipeline knowing their
internals: ``port_scan`` records the open ports it discovers here, and
downstream modules (``web_vuln``, ``tls``, …) read them via their
``applies_to`` / ``run`` methods to decide *whether* and *where* to run.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

# Ports commonly serving HTTP/HTTPS even when nmap can't name the service.
_HTTP_PORTS = {80, 8080, 8000, 8888}
_HTTPS_PORTS = {443, 8443}
# SMB (file sharing) and SSH ports, by convention.
_SMB_PORTS = {139, 445}
_SSH_PORTS = {22}


def is_domain(host: str) -> bool:
    """True if ``host`` is a domain name rather than a bare IP address."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


@dataclass
class OpenPort:
    """A single open port discovered during the scan."""

    port: int
    protocol: str
    service: str | None = None
    version: str | None = None
    banner: str | None = None

    @property
    def is_http(self) -> bool:
        svc = (self.service or "").lower()
        # nmap sometimes can't name an HTTP service (falls back to its port-name
        # table, e.g. "ppp" for 3000) even though the banner is clearly HTTP, so
        # also sniff the banner.
        banner = (self.banner or "").lower()
        return (
            svc.startswith("http")
            or self.port in _HTTP_PORTS
            or self.port in _HTTPS_PORTS
            or "http/" in banner
        )

    @property
    def is_tls(self) -> bool:
        svc = (self.service or "").lower()
        return "https" in svc or "ssl" in svc or "tls" in svc or self.port in _HTTPS_PORTS

    @property
    def is_smb(self) -> bool:
        svc = (self.service or "").lower()
        return (
            self.port in _SMB_PORTS
            or "microsoft-ds" in svc
            or "netbios-ssn" in svc
            or "smb" in svc
        )

    @property
    def is_ssh(self) -> bool:
        return self.port in _SSH_PORTS or (self.service or "").lower().startswith("ssh")

    @property
    def scheme(self) -> str:
        return "https" if self.is_tls else "http"

    def url(self, host: str) -> str:
        """The base URL for reaching this port on ``host`` (e.g. ``http://host:8080``)."""
        return f"{self.scheme}://{host}:{self.port}"


@dataclass
class ScanContext:
    """Per-scan state shared across modules."""

    scan_id: str
    host: str
    is_domain: bool = False
    open_ports: list[OpenPort] = field(default_factory=list[OpenPort])

    @classmethod
    def for_host(cls, scan_id: str, host: str) -> ScanContext:
        return cls(scan_id=scan_id, host=host, is_domain=is_domain(host))

    def http_ports(self) -> list[OpenPort]:
        return [p for p in self.open_ports if p.is_http]

    def tls_ports(self) -> list[OpenPort]:
        return [p for p in self.open_ports if p.is_tls]

    def smb_ports(self) -> list[OpenPort]:
        return [p for p in self.open_ports if p.is_smb]

    def ssh_ports(self) -> list[OpenPort]:
        return [p for p in self.open_ports if p.is_ssh]
