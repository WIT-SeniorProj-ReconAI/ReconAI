"""Discovery of available scan modules.

The pipeline reads the modules to run via :func:`all_modules`, which returns the
built-in modules declared in :mod:`app.scanning.modules`.
"""

from __future__ import annotations

from app.scanning.base import ScanModule


def all_modules() -> list[ScanModule]:
    """Every available scan module, in declaration order."""
    from app.scanning.modules import BUILTIN_MODULES

    return list(BUILTIN_MODULES)
