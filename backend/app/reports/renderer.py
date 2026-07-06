"""Render persisted AI analyses as stable web/PDF reports.

The Phase 4 board items call for one Jinja2 report template that powers both a
browser-friendly HTML view and PDF export. This module owns the template context
normalization so the FastAPI routes can stay thin.
"""

from __future__ import annotations

import html
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import bleach
import markdown
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from app.models.report import Report
from app.models.scan import Scan

TEMPLATE_DIR = Path(__file__).with_name("templates")
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
STATUS_CLASSES = {
    "queued": "info",
    "running": "low",
    "completed": "success",
    "failed": "critical",
}
MARKDOWN_TAGS = {
    "a",
    "blockquote",
    "br",
    "code",
    "em",
    "li",
    "ol",
    "p",
    "pre",
    "strong",
    "ul",
}
MARKDOWN_ATTRS = {"a": ["href", "title"]}


@dataclass(frozen=True)
class RenderedReport:
    """Rendered report metadata returned by the HTML renderer."""

    html: str
    filename: str


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(TEMPLATE_DIR),
        autoescape=select_autoescape(("html", "xml", "j2")),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _clean_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value
    return str(value)


def _markdown(value: Any) -> Markup:
    """Render model-authored Markdown safely for the web/PDF report.

    The React app uses react-markdown, so the export should understand the same
    common Markdown constructs. We escape raw HTML before Markdown conversion and
    then sanitize links/allowed tags so model output cannot inject arbitrary HTML.
    """
    text = _clean_str(value)
    escaped = html.escape(text)
    rendered = markdown.markdown(
        escaped,
        extensions=["extra", "sane_lists", "nl2br"],
        output_format="html5",
    )
    cleaned = bleach.clean(
        rendered,
        tags=MARKDOWN_TAGS,
        attributes=MARKDOWN_ATTRS,
        protocols=["http", "https", "mailto"],
        strip=True,
    )
    return Markup(cleaned)


def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        severity = _clean_str(finding.get("severity"), "info").lower()
        counts[severity if severity in counts else "info"] += 1
    return counts


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rank = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
    return sorted(
        findings,
        key=lambda finding: rank.get(_clean_str(finding.get("severity"), "info").lower(), 99),
    )


def build_report_context(scan: Scan, report: Report) -> dict[str, Any]:
    """Build the Jinja context from a loaded ``Scan`` + persisted ``Report``.

    ``Report.summary`` stores the full ``AnalyzeResponse`` JSON from the analysis
    layer. The template receives normalized keys so it can tolerate older rows or
    partially failed analyses without throwing a 500 during export.
    """
    payload = _as_dict(report.summary)
    analysis_report = _as_dict(payload.get("report"))
    findings = [dict(_as_dict(item)) for item in _as_list(analysis_report.get("findings"))]
    findings = _sort_findings(findings)
    for finding in findings:
        severity = _clean_str(finding.get("severity"), "info").lower()
        finding["severity_class"] = severity if severity in SEVERITY_ORDER else "info"
        finding["explanation_html"] = _markdown(finding.get("explanation"))
        finding["remediation_html"] = _markdown(finding.get("remediation"))
        finding["evidence_html"] = _markdown(finding.get("evidence"))
    cve_checks = [_as_dict(item) for item in _as_list(payload.get("cve_checks"))]
    cve_by_id = {
        _clean_str(check.get("id")).upper(): check for check in cve_checks if check.get("id")
    }
    target = scan.target
    generated_at = report.generated_at or datetime.now(UTC)
    safe_host = _clean_str(getattr(target, "host", "target"), "target").replace("/", "_")
    scan_suffix = str(scan.id)[:8] if scan.id else "draft"
    filename = f"reconai-report-{safe_host}-{scan_suffix}.pdf"
    status = _clean_str(scan.status, "unknown")
    risk = _clean_str(analysis_report.get("overall_risk"), "Not rated")
    risk_class = risk.lower() if risk.lower() in SEVERITY_ORDER else "info"

    attack_chains = []
    for item in _as_list(analysis_report.get("attack_chains")):
        if isinstance(item, dict):
            title = _clean_str(item.get("title"), "Attack chain")
            narrative = _clean_str(item.get("narrative"))
        else:
            title = "Attack chain"
            narrative = _clean_str(item)
        attack_chains.append(
            {
                "title": title,
                "narrative": narrative,
                "html": _markdown(narrative),
            }
        )

    return {
        "scan": scan,
        "target": target,
        "report_row": report,
        "analysis": payload,
        "report": analysis_report,
        "findings": findings,
        "attack_chains": attack_chains,
        "cve_checks": cve_checks,
        "cve_by_id": cve_by_id,
        "cve_queries": [_clean_str(item) for item in _as_list(payload.get("cve_queries"))],
        "severity_counts": _severity_counts(findings),
        "generated_at": generated_at,
        "filename": filename,
        "scan_short_id": scan_suffix,
        "pdf_url": f"/api/scans/{scan.id}/report.pdf",
        "status": status,
        "status_class": STATUS_CLASSES.get(status.lower(), "info"),
        "overall_risk": risk,
        "risk_class": risk_class,
        "summary": _clean_str(analysis_report.get("summary"), "No executive summary available."),
        "summary_html": _markdown(
            _clean_str(analysis_report.get("summary"), "No executive summary available.")
        ),
        "model": _clean_str(payload.get("model"), "unknown model"),
        "latency_ms": payload.get("latency_ms"),
        "usage": payload.get("usage"),
        "cost_usd": payload.get("cost_usd"),
        "error": payload.get("error"),
    }


def render_report_html(scan: Scan, report: Report) -> RenderedReport:
    """Render a scan report as standalone HTML."""
    context = build_report_context(scan, report)
    template = _env().get_template("report.html.j2")
    return RenderedReport(html=template.render(**context), filename=context["filename"])


def render_report_pdf(scan: Scan, report: Report) -> tuple[bytes, str]:
    """Render a scan report as PDF bytes using the same Jinja HTML template."""
    rendered = render_report_html(scan, report)
    # WeasyPrint can take noticeable time to import and requires system libraries,
    # so keep the dependency lazy: HTML report viewing still works even if PDF
    # generation is the only path with a local install problem.
    from weasyprint import HTML

    pdf = HTML(string=rendered.html, base_url=str(TEMPLATE_DIR)).write_pdf()
    return pdf, rendered.filename
