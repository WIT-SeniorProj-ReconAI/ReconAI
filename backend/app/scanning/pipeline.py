"""Pipeline orchestration: order modules, run the ones that apply, collect results.

The pipeline is deliberately ignorant of what any module *does*. It only knows
how to order them by their declared ``requires`` dependencies, skip the ones
whose ``applies_to`` is false for this target, and isolate failures so one bad
module can't sink the whole scan. Modules cooperate through the shared
:class:`~app.scanning.context.ScanContext`, not through the pipeline.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator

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


async def iter_pipeline(
    ctx: ScanContext, modules: list[ScanModule]
) -> AsyncIterator[tuple[str, ModuleResult, int, int]]:
    """Yield ``(module_name, result, done, total)`` as each applicable module finishes.

    Lets the caller persist results incrementally (one ``scan_result`` row at a
    time) and drive a progress bar, instead of waiting for the whole pipeline.
    Ordering, ``applies_to`` gating, and per-module failure isolation match
    :func:`run_pipeline`: a module that raises is yielded with a ``"skipped"``
    (tool missing) or ``"error"`` ``raw_output`` rather than aborting the run.

    ``total`` can't be known up front because a module's ``applies_to`` may depend
    on what an earlier module discovered (web/TLS modules only apply once
    ``port_scan`` finds the ports). So it's re-estimated after each module as
    ``done`` + the modules still ahead that currently apply. The context only
    gains information as upstream modules run, so this is always ``>= done`` and
    converges to the exact count by the final module.
    """
    ordered = order_modules(modules)
    done = 0
    for i, module in enumerate(ordered):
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
        done += 1
        ahead = sum(1 for m in ordered[i + 1 :] if m.applies_to(ctx))
        yield module.name, result, done, done + ahead


async def run_pipeline(
    ctx: ScanContext, modules: list[ScanModule]
) -> list[tuple[str, ModuleResult]]:
    """Run the applicable modules in dependency order, collecting all results.

    Thin collector over :func:`iter_pipeline` for callers (and tests) that want
    the full list at once.
    """
    return [(name, result) async for name, result, _done, _total in iter_pipeline(ctx, modules)]
