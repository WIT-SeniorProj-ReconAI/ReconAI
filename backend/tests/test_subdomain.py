"""Tests for the subdomain module's crt.sh parsing + finding builder — no network."""

from __future__ import annotations

from app.scanning.modules.subdomain import _names_from_crtsh, build_findings


def test_names_flatten_dedupe_and_strip_wildcards() -> None:
    rows = [
        {"name_value": "www.example.com\n*.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "www.example.com"},  # duplicate
        {"name_value": "example.com"},  # apex kept
    ]
    names = _names_from_crtsh(rows, "example.com")
    assert names == ["api.example.com", "example.com", "www.example.com"]


def test_names_exclude_unrelated_domains() -> None:
    rows = [{"name_value": "evil.com\nsub.example.com.evil.com\nok.example.com"}]
    assert _names_from_crtsh(rows, "example.com") == ["ok.example.com"]


def test_build_findings_with_names() -> None:
    result = build_findings("example.com", ["api.example.com", "www.example.com"])
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.module == "subdomain"
    assert finding.target.host == "example.com"
    assert finding.evidence["count"] == 2
    assert finding.evidence["subdomains"] == ["api.example.com", "www.example.com"]


def test_build_findings_empty_yields_no_findings() -> None:
    result = build_findings("example.com", [])
    assert result.findings == []
    assert result.raw_output["subdomains"] == []
