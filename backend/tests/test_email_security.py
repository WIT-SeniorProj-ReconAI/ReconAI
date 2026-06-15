"""Tests for the email-security posture logic — no network."""

from __future__ import annotations

from app.scanning.modules.email_security import _dmarc_policy, build_findings


def test_dmarc_policy_extraction() -> None:
    assert _dmarc_policy("v=DMARC1; p=reject; rua=mailto:x@y") == "reject"
    assert _dmarc_policy("v=DMARC1; p=none") == "none"
    assert _dmarc_policy("v=DMARC1; rua=mailto:x@y") is None
    assert _dmarc_policy(None) is None


def test_full_protection_has_no_issues() -> None:
    records = {
        "spf": "v=spf1 include:_spf.google.com ~all",
        "dmarc": "v=DMARC1; p=reject",
        "dkim": {"google": "v=DKIM1; k=rsa; p=MIGf..."},
    }
    result = build_findings("example.com", records)
    finding = result.findings[0]
    assert finding.module == "email_security"
    assert finding.evidence["issues"] == []
    assert finding.evidence["dmarc_policy"] == "reject"
    assert finding.evidence["dkim_selectors"] == ["google"]


def test_missing_records_flagged() -> None:
    result = build_findings("example.com", {"spf": None, "dmarc": None, "dkim": {}})
    issues = result.findings[0].evidence["issues"]
    assert any("SPF" in i for i in issues)
    assert any("DMARC" in i for i in issues)
    assert any("DKIM" in i for i in issues)


def test_weak_dmarc_policy_flagged() -> None:
    records = {"spf": "v=spf1 ~all", "dmarc": "v=DMARC1; p=none", "dkim": {"default": "v=DKIM1"}}
    issues = build_findings("example.com", records).findings[0].evidence["issues"]
    assert any("monitor-only" in i for i in issues)
    # SPF/DKIM present, so only the weak-DMARC issue is raised.
    assert len(issues) == 1
