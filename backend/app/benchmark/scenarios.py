"""Loading and hashing of reviewed immutable benchmark scenarios."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from app.benchmark.schema import Scenario

SCENARIO_DIR = Path(__file__).with_name("fixtures")


def fixture_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_scenarios(directory: Path = SCENARIO_DIR) -> list[tuple[Scenario, str]]:
    paths = sorted(directory.glob("[0-9][0-9]-*.json"))
    manifest = json.loads((directory / "SHA256SUMS.json").read_text())
    if set(manifest) != {path.name for path in paths}:
        raise ValueError("benchmark fixture manifest does not match the fixture file set")
    if not all(fixture_hash(path) == manifest[path.name] for path in paths):
        raise ValueError("benchmark fixture hash mismatch; review and update the manifest")
    items = [
        (Scenario.model_validate(json.loads(path.read_text())), fixture_hash(path))
        for path in paths
    ]
    if len(items) != 5:
        raise ValueError(f"expected exactly five benchmark scenarios, found {len(items)}")
    return items


def verify_manifest(directory: Path = SCENARIO_DIR) -> bool:
    manifest = json.loads((directory / "SHA256SUMS.json").read_text())
    return all(fixture_hash(directory / name) == digest for name, digest in manifest.items())
