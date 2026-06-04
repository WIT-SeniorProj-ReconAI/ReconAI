"""The ``ScanModule`` contract — the heart of the modular scanning engine.

A new scanner is added by subclassing :class:`ScanModule`, implementing
``run``, and adding an instance to ``BUILTIN_MODULES`` (see
:mod:`app.scanning.modules`). The pipeline discovers it automatically; nothing
else in the engine changes.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from app.scanning.context import ScanContext
from app.scanning.schema import ModuleResult


class ScanModule(ABC):
    """A single reconnaissance step in the scan pipeline."""

    #: Stable identifier. Stored verbatim in ``scan_result.module``.
    name: str

    #: Names of modules that must run before this one, so their results are in
    #: the context. e.g. web/TLS modules declare ``requires = ("port_scan",)``.
    requires: tuple[str, ...] = ()

    def applies_to(self, ctx: ScanContext) -> bool:
        """Whether this module should run for the given context.

        Defaults to always. Override to gate on context — e.g. ``tls`` only on
        TLS ports, ``subdomain`` only when the target is a domain.
        """
        return True

    @abstractmethod
    async def run(self, ctx: ScanContext) -> ModuleResult:
        """Execute the module, mutating ``ctx`` with anything downstream modules
        need (e.g. discovered open ports), and return its raw output + findings.
        """
        raise NotImplementedError
