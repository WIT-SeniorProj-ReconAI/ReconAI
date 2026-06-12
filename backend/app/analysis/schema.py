"""Schemas for the AI analysis PoC: the model's structured output + API I/O.

The report models are deliberately *lenient* — different models drift on shape
(e.g. returning a single string where a list is expected, or a nested object for
a text field), and one such quirk shouldn't sink the whole report. The
validators below coerce the common variants instead of failing.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Kept as plain strings (not an enum) so a model returning slightly different
# casing/wording doesn't fail validation; the UI normalizes for display.
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _to_str(value: Any) -> Any:
    """Coerce a non-string scalar/structure to a string (leave None as-is)."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, bool | int | float):
        return str(value)
    return json.dumps(value, default=str)


class AnalysisFinding(BaseModel):
    model_config = ConfigDict(extra="ignore")

    title: str
    severity: str = "info"
    affected: str | None = None
    explanation: str = ""
    remediation: str = ""
    evidence: str | None = None
    cves: list[str] = Field(default_factory=list[str])

    @field_validator(
        "title", "severity", "affected", "explanation", "remediation", "evidence",
        mode="before",
    )
    @classmethod
    def _stringify(cls, value: Any) -> Any:
        return _to_str(value)

    @field_validator("cves", mode="before")
    @classmethod
    def _coerce_cves(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [value] if value.strip() else []
        if isinstance(value, list):
            return [str(item).strip() for item in value if item]
        return [str(value)]


class AnalysisReport(BaseModel):
    """The structured assessment the model is asked to produce."""

    model_config = ConfigDict(extra="ignore")

    summary: str = ""
    overall_risk: str | None = None
    findings: list[AnalysisFinding] = Field(default_factory=list[AnalysisFinding])
    attack_chains: list[str] = Field(default_factory=list[str])

    @field_validator("findings", mode="before")
    @classmethod
    def _coerce_findings(cls, value: Any) -> Any:
        return value or []

    @field_validator("attack_chains", mode="before")
    @classmethod
    def _coerce_chains(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [value] if value.strip() else []
        if isinstance(value, list):
            return [_to_str(item) for item in value if item is not None]
        return [_to_str(value)]


class ModelOption(BaseModel):
    id: str
    label: str


class CveCheck(BaseModel):
    """Result of validating a model-cited CVE id against the NVD (design doc §4).

    ``verified``: True = exists in NVD, False = no such id (likely fabricated),
    None = the lookup itself failed (don't penalize the model).
    """

    id: str
    verified: bool | None = None
    severity: str | None = None
    summary: str | None = None
    url: str | None = None
    # In the CISA KEV catalog → actively exploited in the wild (board #11).
    in_kev: bool = False


class AnalyzeRequest(BaseModel):
    model: str
    lookup_cves: bool = True


class AnalyzeResponse(BaseModel):
    """What the API returns: the parsed report plus run metadata (and, on
    failure, the error and the raw model text for debugging)."""

    model: str
    latency_ms: int
    usage: dict[str, Any] | None = None
    # Estimated USD cost of the model calls for this scan, when the provider
    # reports it (board #18). Token counts live in ``usage``.
    cost_usd: float | None = None
    report: AnalysisReport | None = None
    cve_checks: list[CveCheck] = Field(default_factory=list[CveCheck])
    cve_queries: list[str] = Field(default_factory=list[str])
    error: str | None = None
    raw: str | None = None
