"""Tests for Phase 4 report rendering (no database or PDF native deps required)."""

from __future__ import annotations

from datetime import UTC, datetime

from app.models.report import Report
from app.models.scan import Scan
from app.models.target import Target
from app.reports.renderer import build_report_context, render_report_html


def _scan_and_report() -> tuple[Scan, Report]:
    target = Target(host="example.test", auth_proof="lab authorization")
    scan = Scan(target=target, status="completed", analysis_status="done")
    report = Report(
        scan=scan,
        generated_at=datetime(2026, 6, 23, 12, 0, tzinfo=UTC),
        summary={
            "model": "test/model",
            "latency_ms": 1234,
            "usage": {"total_tokens": 99},
            "cost_usd": 0.0123,
            "report": {
                "summary": "Patch the **exposed admin** service.",
                "overall_risk": "high",
                "findings": [
                    {
                        "title": "Info banner",
                        "severity": "info",
                        "affected": "tcp/80",
                        "explanation": "Server leaks a version string.",
                        "remediation": "Hide or normalize banners.",
                        "evidence": "Apache/2.4",
                        "cves": [],
                    },
                    {
                        "title": "Outdated admin console",
                        "severity": "critical",
                        "affected": "tcp/8443",
                        "explanation": (
                            "A vulnerable admin console is reachable.\n\n"
                            "- Internet-facing\n"
                            "- Old version"
                        ),
                        "remediation": "Upgrade and restrict access. See [NVD](https://nvd.nist.gov/).",
                        "evidence": "console version 1.0",
                        "cves": ["CVE-2021-44228", "CVE-2099-0001"],
                    },
                ],
                "attack_chains": ["Use leaked version data to target the admin console."],
            },
            "cve_checks": [
                {
                    "id": "CVE-2021-44228",
                    "verified": True,
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
                    "in_kev": True,
                },
                {"id": "CVE-2099-0001", "verified": False, "url": None, "in_kev": False},
            ],
            "cve_queries": ["Apache"],
        },
    )
    scan.report = report
    return scan, report


def test_build_report_context_sorts_and_counts_findings() -> None:
    scan, report = _scan_and_report()
    context = build_report_context(scan, report)

    assert context["target"].host == "example.test"
    assert context["severity_counts"]["critical"] == 1
    assert context["severity_counts"]["info"] == 1
    assert context["findings"][0]["severity"] == "critical"
    assert context["findings"][0]["severity_class"] == "critical"
    assert context["cve_by_id"]["CVE-2021-44228"]["in_kev"] is True
    assert context["scan_short_id"] == "draft"
    assert context["status_class"] == "success"
    assert context["pdf_url"].endswith("/report.pdf")


def test_render_report_html_contains_summary_and_escapes_content() -> None:
    scan, report = _scan_and_report()
    report.summary["report"]["summary"] = (
        "Summary with **exposed admin** and <script>alert('x')</script>"
    )

    rendered = render_report_html(scan, report)

    assert "<h1>ReconAI</h1>" in rendered.html
    assert "AI-powered vulnerability report for" in rendered.html
    assert "ReconAI vulnerability assessment" not in rendered.html
    assert "Stable web URL" not in rendered.html
    assert "<strong>Status:</strong>" not in rendered.html
    assert "<strong>completed</strong>" not in rendered.html
    assert "Outdated admin console" in rendered.html
    assert "<strong>exposed admin</strong>" in rendered.html
    assert "<li>Internet-facing</li>" in rendered.html
    assert '<a href="https://nvd.nist.gov/">NVD</a>' in rendered.html
    assert '<a class="cve" href="https://nvd.nist.gov/vuln/detail/CVE-2021-44228">' in rendered.html
    assert '<span>CVE-2021-44228</span><span class="cve-link-icon">↗</span>' in rendered.html
    assert '<span class="kev-badge">KEV</span>' in rendered.html
    assert '<a class="cve" href="https://nvd.nist.gov/vuln/detail/CVE-2099-0001">' in rendered.html
    assert "✗ not in NVD" not in rendered.html
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in rendered.html
    assert "<script>alert('x')</script>" not in rendered.html
