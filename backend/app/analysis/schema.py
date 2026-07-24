"""Schemas for the AI analysis PoC: the model's structured output + API I/O.

The report models are deliberately *lenient* — different models drift on shape
(e.g. returning a single string where a list is expected, or a nested object for
a text field), and one such quirk shouldn't sink the whole report. The
validators below coerce the common variants instead of failing.
"""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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


def _title_from_chain(text: str) -> str:
    """Best-effort fallback title for legacy string-only attack chains."""
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        line = re.sub(r"^#+\s*", "", line)
        line = re.sub(r"^\d+[\).]\s*", "", line)
        line = re.sub(r"^\*\*(.+?)\*\*:?\s*", r"\1", line)
        line = line.strip(" -*:")
        if line:
            return line[:80]
    return "Attack chain"


def _split_chain_string(text: str) -> list[dict[str, str]] | None:
    """Split legacy combined chain text only when it has explicit chain headings."""
    matches = list(
        re.finditer(
            r"(?im)^(?:#{1,6}\s*)?(?:\*\*)?(?:attack\s+chain|chain)\s+\d+[:.)-]?\s*(.*?)(?:\*\*)?\s*$",
            text,
        )
    )
    if len(matches) < 2:
        return None

    chains: list[dict[str, str]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        narrative = text[match.start() : end].strip()
        title = match.group(1).strip(" -*:") or _title_from_chain(narrative)
        chains.append({"title": title, "narrative": narrative})
    return chains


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
        "title",
        "severity",
        "affected",
        "explanation",
        "remediation",
        "evidence",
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


class AnalysisAttackChain(BaseModel):
    model_config = ConfigDict(extra="ignore")

    title: str = ""
    narrative: str = ""

    @field_validator("title", "narrative", mode="before")
    @classmethod
    def _stringify(cls, value: Any) -> Any:
        return "" if value is None else _to_str(value)

    @model_validator(mode="before")
    @classmethod
    def _coerce_legacy_shapes(cls, value: Any) -> Any:
        if isinstance(value, str):
            return {"title": _title_from_chain(value), "narrative": value}
        if isinstance(value, dict):
            data = dict(value)
            if "narrative" not in data:
                for key in ("chain", "description", "text", "steps"):
                    if key in data:
                        data["narrative"] = data[key]
                        break
            return data
        return {"title": _title_from_chain(_to_str(value) or ""), "narrative": _to_str(value)}

    @model_validator(mode="after")
    def _fill_title(self) -> AnalysisAttackChain:
        if not self.title.strip():
            self.title = _title_from_chain(self.narrative)
        return self


class AnalysisReport(BaseModel):
    """The structured assessment the model is asked to produce."""

    model_config = ConfigDict(extra="ignore")

    summary: str = ""
    overall_risk: str | None = None
    findings: list[AnalysisFinding] = Field(default_factory=list[AnalysisFinding])
    attack_chains: list[AnalysisAttackChain] = Field(default_factory=list[AnalysisAttackChain])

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
            if not value.strip():
                return []
            return _split_chain_string(value) or [value]
        if isinstance(value, list):
            chains: list[Any] = []
            for item in value:
                if item is None:
                    continue
                if isinstance(item, str):
                    chains.extend(_split_chain_string(item) or [item])
                else:
                    chains.append(item)
            return chains
        return [value]


class ModelOption(BaseModel):
    id: str
    label: str
    lab: str
    is_default: bool = False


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


class AnalysisState(BaseModel):
    analysis_status: str
    analysis: AnalyzeResponse | None = None
