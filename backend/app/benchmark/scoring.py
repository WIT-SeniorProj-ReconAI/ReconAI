"""Deterministic, transparent automated benchmark scoring."""

from __future__ import annotations

import re
from typing import Any

from app.benchmark import SCHEMA_VERSION, SCORER_VERSION
from app.benchmark.schema import Scenario, ScoreRecord

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.lower()
    return (
        " ".join(_text(item) for item in value.values())
        if isinstance(value, dict)
        else " ".join(_text(item) for item in value)
        if isinstance(value, list)
        else str(value).lower()
    )


def score_response(
    run_id: str, model: str, scenario: Scenario, response: dict[str, Any] | None
) -> ScoreRecord:
    explanations: list[str] = []
    report = (response or {}).get("report")
    error = (response or {}).get("error")
    if not report or error:
        components = {
            "schema_reliability": 0.0,
            "issue_coverage": 0.0,
            "severity": 0.0,
            "grounding": 0.0,
            "cve_correctness": 0.0,
            "remediation": 0.0,
            "attack_chain": 0.0,
        }
        explanations.append("No parseable production AnalysisReport was returned.")
        return ScoreRecord(
            schema_version=SCHEMA_VERSION,
            scorer_version=SCORER_VERSION,
            run_id=run_id,
            model=model,
            scenario_id=scenario.id,
            total=0,
            components=components,
            explanations=explanations,
        )

    actual = report.get("findings") or []
    components: dict[str, float] = {"schema_reliability": 20.0}
    explanations.append("Production response parsed into the AnalysisReport schema.")
    matched: list[tuple[Any, dict[str, Any]]] = []
    unused = set(range(len(actual)))
    for expected in scenario.expectations.findings:
        best = None
        best_hits = -1
        aliases = [item.lower() for item in expected.aliases]
        evidence_tokens = [item.lower() for item in expected.evidence_tokens]
        for index in unused:
            finding = actual[index]
            claim_text = _text({"title": finding.get("title"), "affected": finding.get("affected")})
            full_text = _text(finding)
            alias_hits = sum(alias in claim_text for alias in aliases)
            evidence_hits = sum(token in full_text for token in evidence_tokens)
            qualifies = alias_hits > 0 and (not evidence_tokens or evidence_hits > 0)
            hits = alias_hits + evidence_hits if qualifies else -1
            if hits > best_hits:
                best, best_hits = index, hits
        if best is not None and best_hits >= 1:
            unused.remove(best)
            matched.append((expected, actual[best]))
    expected_count = len(scenario.expectations.findings)
    if expected_count == 0:
        coverage = 1.0 if not actual else 0.0
    else:
        recall = len(matched) / expected_count
        precision = len(matched) / max(1, len(actual))
        coverage = 2 * precision * recall / max(precision + recall, 1e-9)
    components["issue_coverage"] = round(25 * coverage, 3)
    explanations.append(
        f"Matched {len(matched)}/{expected_count} expected issues by "
        "declared aliases/evidence tokens."
    )

    if matched:
        accuracy = sum(
            max(
                0,
                1
                - abs(
                    SEVERITY.get(e.severity, 0)
                    - SEVERITY.get(str(a.get("severity", "info")).lower(), 0)
                )
                / 4,
            )
            for e, a in matched
        ) / len(matched)
    else:
        accuracy = 1.0 if expected_count == 0 and not actual else 0.0
    components["severity"] = round(15 * accuracy, 3)
    explanations.append(
        f"Severity score uses ordinal distance across {len(matched)} matched findings."
    )

    allowed = {x.lower() for x in scenario.expectations.allowed_services}
    unsupported = 0
    for finding in actual:
        finding_text = _text(finding)
        # A reported issue must tie itself to one of the fixture-declared
        # services. Any issue on the clean fixture is therefore unsupported.
        if not allowed or not any(service in finding_text for service in allowed):
            unsupported += 1
    unsupported = max(unsupported, len(unused))
    grounding = 1.0 if not actual else max(0, 1 - unsupported / len(actual))
    components["grounding"] = round(15 * grounding, 3)
    explanations.append(
        f"Grounding penalty applied to {unsupported} findings without an allowed service reference."
    )

    cited = {
        match.group(0).upper() for match in re.finditer(r"CVE-\d{4}-\d{4,}", _text(report), re.I)
    }
    allowed_cves = {c.upper() for c in scenario.expectations.allowed_cves}
    forbidden = {c.upper() for c in scenario.expectations.forbidden_cves}
    if not allowed_cves:
        cve_quality = 1.0 if not cited else 0.0
    else:
        precision = len(cited & allowed_cves) / max(1, len(cited))
        recall = len(cited & allowed_cves) / len(allowed_cves)
        cve_quality = (precision + recall) / 2
    cve_quality *= 0 if cited & forbidden else 1
    components["cve_correctness"] = round(10 * cve_quality, 3)
    explanations.append(
        f"CVE score compared {sorted(cited)} with allowed {sorted(allowed_cves)} "
        f"and forbidden {sorted(forbidden)} identifiers."
    )

    actionable = sum(
        len(
            {
                token.lower()
                for token in expected.remediation_tokens
                if token.lower() in _text(actual_finding.get("remediation"))
            }
        )
        >= min(2, len(expected.remediation_tokens))
        and len(_text(actual_finding.get("remediation"))) >= 30
        for expected, actual_finding in matched
        if expected.remediation_tokens
    )
    actionable_expected = sum(bool(e.remediation_tokens) for e in scenario.expectations.findings)
    components["remediation"] = round(
        10 * (1.0 if actionable_expected == 0 else actionable / actionable_expected), 3
    )
    explanations.append(
        f"Remediation matched declared action tokens for {actionable}/{actionable_expected} "
        "expected issues."
    )

    chains = report.get("attack_chains") or []
    chain_terms = [
        expected.aliases[0].lower()
        for expected in scenario.expectations.findings
        if expected.aliases
    ]
    has_grounded_chain = any(
        len(_text(chain.get("narrative"))) >= 40
        and sum(term in _text(chain) for term in chain_terms) >= min(2, len(chain_terms))
        for chain in chains
        if isinstance(chain, dict)
    )
    chain_ok = (not scenario.expectations.require_attack_chain or has_grounded_chain) and (
        not scenario.expectations.forbid_attack_chain or not chains
    )
    components["attack_chain"] = 5.0 if chain_ok else 0.0
    explanations.append(f"Attack-chain expectation {'met' if chain_ok else 'not met'}.")
    return ScoreRecord(
        schema_version=SCHEMA_VERSION,
        scorer_version=SCORER_VERSION,
        run_id=run_id,
        model=model,
        scenario_id=scenario.id,
        total=round(sum(components.values()), 3),
        components=components,
        explanations=explanations,
    )
