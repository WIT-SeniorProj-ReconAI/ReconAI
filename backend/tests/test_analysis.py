"""Tests for the analysis PoC's lenient parsing — no network/model calls."""

from __future__ import annotations

from app.analysis.schema import AnalysisFinding, AnalysisReport
from app.analysis.service import _cited_cves, _parse_report


def test_attack_chains_string_is_coerced_to_titled_chain() -> None:
    report = AnalysisReport.model_validate({"summary": "s", "attack_chains": "one chain"})
    assert len(report.attack_chains) == 1
    assert report.attack_chains[0].title == "one chain"
    assert report.attack_chains[0].narrative == "one chain"


def test_attack_chain_objects_are_preserved() -> None:
    report = AnalysisReport.model_validate(
        {
            "summary": "s",
            "attack_chains": [
                {"title": "Web shell path", "narrative": "Exploit web vuln, then pivot."}
            ],
        }
    )
    assert report.attack_chains[0].title == "Web shell path"
    assert report.attack_chains[0].narrative == "Exploit web vuln, then pivot."


def test_combined_attack_chain_string_splits_on_explicit_headings() -> None:
    report = AnalysisReport.model_validate(
        {
            "summary": "s",
            "attack_chains": (
                "Attack chain 1: Web app to shell\n"
                "- Exploit the web service.\n\n"
                "Attack chain 2: DNS leak to admin discovery\n"
                "- Use DNS data to find the panel."
            ),
        }
    )
    assert [chain.title for chain in report.attack_chains] == [
        "Web app to shell",
        "DNS leak to admin discovery",
    ]
    assert "Exploit the web service" in report.attack_chains[0].narrative


def test_finding_nonstring_fields_are_stringified() -> None:
    report = AnalysisReport.model_validate(
        {
            "summary": "s",
            "findings": [{"title": "t", "severity": "high", "evidence": {"k": "v"}}],
        }
    )
    assert len(report.findings) == 1
    evidence = report.findings[0].evidence
    assert isinstance(evidence, str) and "k" in evidence


def test_null_findings_becomes_empty_list() -> None:
    report = AnalysisReport.model_validate({"summary": "s", "findings": None})
    assert report.findings == []


def test_parse_report_extracts_json_from_prose() -> None:
    body = '{"summary": "hi", "findings": [], "attack_chains": []}'
    content = f"Here is the report:\n```json\n{body}\n```"
    report, error = _parse_report(content)
    assert error is None
    assert report is not None and report.summary == "hi"


def test_parse_report_repairs_common_model_json_mistakes() -> None:
    content = """
    Here is the report:
    {
      summary: 'hi',
      overall_risk: 'high',
      findings: [
        {title: 'Broken JSON shape', severity: 'medium', cves: ['CVE-2021-44228',],},
      ],
      attack_chains: ['Step 1',],
    }
    """
    report, error = _parse_report(content)

    assert error is None
    assert report is not None
    assert report.summary == "hi"
    assert report.overall_risk == "high"
    assert report.findings[0].title == "Broken JSON shape"
    assert report.findings[0].cves == ["CVE-2021-44228"]


def test_parse_report_rejects_non_json() -> None:
    report, error = _parse_report("not json at all")
    assert report is None and error


def test_parse_report_rejects_repaired_non_object() -> None:
    report, error = _parse_report("```json\n\n```")

    assert report is None
    assert error == "model did not return a JSON object matching the report schema"


def test_parse_report_orders_findings_by_severity() -> None:
    report, error = _parse_report(
        """
        {
          "summary": "s",
          "findings": [
            {"title": "low issue", "severity": "low"},
            {"title": "critical issue", "severity": "critical"},
            {"title": "medium issue", "severity": "medium"}
          ],
          "attack_chains": []
        }
        """
    )

    assert error is None
    assert report is not None
    assert [finding.title for finding in report.findings] == [
        "critical issue",
        "medium issue",
        "low issue",
    ]


def test_cve_field_coerces_string_to_list() -> None:
    finding = AnalysisFinding.model_validate({"title": "t", "cves": "CVE-2021-44224"})
    assert finding.cves == ["CVE-2021-44224"]


def test_cited_cves_dedupes_and_filters_garbage() -> None:
    report = AnalysisReport.model_validate(
        {
            "summary": "s",
            "findings": [
                {"title": "a", "cves": ["CVE-2021-44224", "not-a-cve", "cve-2021-44224"]},
                {"title": "b", "cves": ["CVE-2016-10009"]},
            ],
        }
    )
    # well-formed only, uppercased, de-duplicated, first-seen order
    assert _cited_cves(report) == ["CVE-2021-44224", "CVE-2016-10009"]
