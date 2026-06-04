"""Built-in scan modules.

To add a scanner: create a module file in this package, then add an instance to
``BUILTIN_MODULES``. The pipeline discovers it automatically and orders it by
its declared ``requires`` dependencies.
"""

from app.scanning.base import ScanModule
from app.scanning.modules.dns import DnsModule
from app.scanning.modules.port_scan import PortScanModule
from app.scanning.modules.tls import TlsModule
from app.scanning.modules.web_fingerprint import WebFingerprintModule
from app.scanning.modules.web_vuln import WebVulnModule

#: Built-in modules in declaration order; the pipeline reorders by dependencies.
BUILTIN_MODULES: list[ScanModule] = [
    PortScanModule(),
    DnsModule(),
    WebFingerprintModule(),
    WebVulnModule(),
    TlsModule(),
]

__all__ = ["BUILTIN_MODULES"]
