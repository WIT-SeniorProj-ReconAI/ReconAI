"""Typed benchmark fixtures and artifacts."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ExpectedFinding(BaseModel):
    id: str
    aliases: list[str]
    severity: str
    evidence_tokens: list[str] = Field(default_factory=list)
    remediation_tokens: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)


class Expectations(BaseModel):
    findings: list[ExpectedFinding] = Field(default_factory=list)
    allowed_services: list[str] = Field(default_factory=list)
    allowed_cves: list[str] = Field(default_factory=list)
    forbidden_cves: list[str] = Field(default_factory=list)
    require_attack_chain: bool = False
    forbid_attack_chain: bool = False


class Scenario(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    version: int
    title: str
    description: str
    host: str
    findings: list[dict[str, Any]]
    expectations: Expectations
    frozen_cve_search: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    frozen_cve_verify: dict[str, dict[str, Any]] = Field(default_factory=dict)


class RunRecord(BaseModel):
    schema_version: str
    scorer_version: str
    run_id: str
    timestamp_utc: str
    git_sha: str
    fixture_sha256: str
    prompt_sha256: str
    model: str
    scenario_id: str
    phase: Literal["smoke", "measured"]
    repeat: int
    seed: int
    lookup_mode: Literal["disabled", "frozen"]
    status: Literal["completed", "failed", "skipped"]
    reason: str | None = None
    reserve_usd: float
    response: dict[str, Any] | None = None


class ScoreRecord(BaseModel):
    schema_version: str
    scorer_version: str
    run_id: str
    model: str
    scenario_id: str
    total: float
    components: dict[str, float]
    explanations: list[str]


class BudgetState(BaseModel):
    cap_usd: float
    spent_usd: float = 0.0
    reserve_usd: float
    stopped: bool = False
    reason: str | None = None
