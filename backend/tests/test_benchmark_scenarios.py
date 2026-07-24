from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from app.benchmark.scenarios import SCENARIO_DIR, load_scenarios, verify_manifest


def test_five_immutable_authorized_scenarios_and_hashes() -> None:
    scenarios = load_scenarios()

    assert len(scenarios) == 5
    assert verify_manifest()
    assert len({digest for _, digest in scenarios}) == 5
    assert all(scenario.host.endswith(".example.test") for scenario, _ in scenarios)
    assert all(scenario.expectations is not None for scenario, _ in scenarios)
    assert next(s for s, _ in scenarios if s.id == "clean-minimal").findings == []


def test_loader_fails_closed_when_fixture_hash_changes(tmp_path: Path) -> None:
    fixtures = tmp_path / "fixtures"
    shutil.copytree(SCENARIO_DIR, fixtures)
    path = fixtures / "01-clean-minimal.json"
    path.write_text(path.read_text() + "\n")

    with pytest.raises(ValueError, match="hash mismatch"):
        load_scenarios(fixtures)
