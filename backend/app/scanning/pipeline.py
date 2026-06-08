"""Pipeline orchestration: order modules, run the ones that apply, collect results.

The pipeline is deliberately ignorant of what any module *does*. It only knows
how to order them by their declared ``requires`` dependencies, skip the ones
whose ``applies_to`` is false for this target, and isolate failures so one bad
module can't sink the whole scan. Modules cooperate through the shared
:class:`~app.scanning.context.ScanContext`, not through the pipeline.
"""

from __future__ import annotations

import logging

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.runner import ToolNotInstalledError
from app.scanning.schema import ModuleResult

logger = logging.getLogger("reconai.scanning.pipeline")


def order_modules(modules: list[ScanModule]) -> list[ScanModule]:
    """Topologically sort ``modules`` by their ``requires`` edges.

    Dependencies on modules not present in ``modules`` are ignored (the missing
    module simply contributed nothing to the context). Raises ``ValueError`` on
    a dependency cycle. Ties preserve the input order for determinism.
    """
    by_name = {m.name: m for m in modules}
    visited: dict[str, int] = {}  # 0 = visiting, 1 = done
    ordered: list[ScanModule] = []

    def visit(module: ScanModule) -> None:
        state = visited.get(module.name)
        if state == 1:
            return
        if state == 0:
            raise ValueError(f"dependency cycle involving module {module.name!r}")
        visited[module.name] = 0
        for dep in module.requires:
            dep_module = by_name.get(dep)
            if dep_module is not None:
                visit(dep_module)
        visited[module.name] = 1
        ordered.append(module)

    for module in modules:
        visit(module)
    return ordered


async def run_pipeline(
    ctx: ScanContext, modules: list[ScanModule]
) -> list[tuple[str, ModuleResult]]:
    """Run the applicable modules in dependency order against ``ctx``.

    Returns ``(module_name, result)`` pairs for every module that ran. A module
    that raises is recorded with a ``status`` of ``"skipped"`` (tool missing) or
    ``"error"`` in its ``raw_output`` rather than aborting the pipeline.
    """
    results: list[tuple[str, ModuleResult]] = []
    for module in order_modules(modules):
        if not module.applies_to(ctx):
            logger.debug("skipping %s: does not apply to target", module.name)
            continue
        try:
            result = await module.run(ctx)
        except ToolNotInstalledError as exc:
            logger.warning("module %s skipped: %s", module.name, exc)
            result = ModuleResult(raw_output={"status": "skipped", "reason": str(exc)})
        except Exception as exc:  # noqa: BLE001 — isolate one module's failure
            logger.exception("module %s failed", module.name)
            result = ModuleResult(
                raw_output={
                    "status": "error",
                    "error": str(exc),
                    "error_type": type(exc).__name__,
                }
            )
        results.append((module.name, result))
    return results
