"""The normalized finding schema shared by every scan module (design doc §4.1).

Every reconnaissance module emits :class:`NormalizedFinding` records so that
downstream stages (CVE enrichment, the LLM analysis layer) need no
module-specific parsing. ``scan_id`` is attached by the pipeline/worker at
persistence time rather than by each module, since the module only knows the
target it was handed.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(UTC)


class TargetRef(BaseModel):
    """The specific host/port/protocol a finding pertains to."""

    host: str
    port: int | None = None
    protocol: str | None = None  # "tcp" | "udp"


class ServiceInfo(BaseModel):
    """Service identification for a finding, when known."""

    name: str | None = None
    version: str | None = None
    banner: str | None = None


class NormalizedFinding(BaseModel):
    """One observation emitted by a scan module (design doc §4.1)."""

    module: str  # "port_scan" | "service_enum" | "web_vuln" | "tls" | "osint" | ...
    target: TargetRef
    service: ServiceInfo = Field(default_factory=ServiceInfo)
    evidence: dict[str, Any] = Field(default_factory=dict)
    observed_at: datetime = Field(default_factory=_utcnow)


class ModuleResult(BaseModel):
    """What a module returns: the raw tool dump plus normalized findings.

    ``raw_output`` is persisted verbatim to ``scan_result.raw_output`` (JSONB);
    ``findings`` are the normalized records the analysis layer consumes.
    """

    raw_output: dict[str, Any] = Field(default_factory=dict)
    findings: list[NormalizedFinding] = Field(default_factory=list[NormalizedFinding])
