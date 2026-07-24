"""Pipeline orchestration tests: ordering, applies_to filtering, error isolation."""

from __future__ import annotations

import pytest

from app.scanning.base import ScanModule
from app.scanning.context import ScanContext
from app.scanning.pipeline import order_modules, run_pipeline
from app.scanning.runner import ToolNotInstalledError
from app.scanning.schema import ModuleResult


class FakeModule(ScanModule):
    def __init__(
        self,
        name: str,
        *,
        requires: tuple[str, ...] = (),
        applies: bool = True,
        raises: Exception | None = None,
    ) -> None:
        self.name = name
        self.requires = requires
        self._applies = applies
        self._raises = raises
        self.ran = False

    def applies_to(self, ctx: ScanContext) -> bool:
        return self._applies

    async def run(self, ctx: ScanContext) -> ModuleResult:
        self.ran = True
        if self._raises is not None:
            raise self._raises
        return ModuleResult(raw_output={"ran": self.name})


def _ctx() -> ScanContext:
    return ScanContext.for_host("scan-1", "10.0.0.5")


def test_order_respects_requires() -> None:
    a = FakeModule("a")
    b = FakeModule("b", requires=("a",))
    # Pass b before a; toposort must still place a first.
    ordered = [m.name for m in order_modules([b, a])]
    assert ordered.index("a") < ordered.index("b")


def test_order_detects_cycle() -> None:
    a = FakeModule("a", requires=("b",))
    b = FakeModule("b", requires=("a",))
    with pytest.raises(ValueError, match="cycle"):
        order_modules([a, b])


def test_order_ignores_missing_dependency() -> None:
    b = FakeModule("b", requires=("not_present",))
    assert [m.name for m in order_modules([b])] == ["b"]


async def test_skips_non_applicable_modules() -> None:
    applies = FakeModule("applies")
    skipped = FakeModule("skipped", applies=False)
    results = await run_pipeline(_ctx(), [applies, skipped])

    assert [name for name, _ in results] == ["applies"]
    assert applies.ran is True
    assert skipped.ran is False


async def test_tool_missing_is_recorded_as_skipped() -> None:
    module = FakeModule("nmap_mod", raises=ToolNotInstalledError("nmap"))
    results = await run_pipeline(_ctx(), [module])

    ((_, result),) = results
    assert result.raw_output["status"] == "skipped"
    assert "nmap" in result.raw_output["reason"]


async def test_one_module_failure_does_not_abort_pipeline() -> None:
    boom = FakeModule("boom", raises=RuntimeError("kaboom"))
    after = FakeModule("after")
    results = await run_pipeline(_ctx(), [boom, after])

    by_name = dict(results)
    assert by_name["boom"].raw_output["status"] == "error"
    assert by_name["boom"].raw_output["error_type"] == "RuntimeError"
    assert after.ran is True  # pipeline continued past the failure
