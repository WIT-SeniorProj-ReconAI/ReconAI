"""Tests for the DNS module's finding builder — no network."""

from __future__ import annotations

from app.scanning.modules.dns import build_findings


def test_present_records_become_one_finding() -> None:
    result = build_findings(
        "example.com",
        {"A": ["1.2.3.4"], "MX": [], "NS": ["ns1.example.com.", "ns2.example.com."]},
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.module == "dns"
    assert finding.target.host == "example.com"
    # Empty record types are dropped from the finding evidence.
    assert finding.evidence["records"] == {
        "A": ["1.2.3.4"],
        "NS": ["ns1.example.com.", "ns2.example.com."],
    }


def test_raw_output_keeps_all_record_types() -> None:
    records = {"A": ["1.2.3.4"], "MX": []}
    result = build_findings("example.com", records)
    assert result.raw_output["records"] == records


def test_no_records_yields_no_findings() -> None:
    result = build_findings("example.com", {"A": [], "MX": [], "TXT": []})
    assert result.findings == []
