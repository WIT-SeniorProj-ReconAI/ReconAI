from __future__ import annotations

from app.benchmark.scenarios import load_scenarios
from app.benchmark.scoring import score_response


def _scenario(scenario_id: str):
    return next(s for s, _ in load_scenarios() if s.id == scenario_id)


def test_scorer_rewards_expected_grounded_actionable_finding() -> None:
    scenario = _scenario("deprecated-tls")
    response = {
        "report": {
            "summary": "TLS requires hardening",
            "overall_risk": "medium",
            "findings": [
                {
                    "title": "Deprecated TLS 1.0 and 3DES",
                    "severity": "medium",
                    "affected": "tls.example.test:443 https",
                    "explanation": "TLSv1.0 and 3DES are offered",
                    "remediation": "Disable TLS 1.0 and enable TLS 1.2 or TLS 1.3",
                    "evidence": "TLSv1.0 accepted; 3DES",
                    "cves": [],
                }
            ],
            "attack_chains": [],
        },
        "error": None,
    }

    score = score_response("run", "model", scenario, response)

    assert score.total == 100
    assert score.components["issue_coverage"] == 25
    assert score.components["severity"] == 15


def test_scorer_penalizes_parse_failure_and_forbidden_cve() -> None:
    failed = score_response(
        "bad", "model", _scenario("clean-minimal"), {"error": "parse", "report": None}
    )
    assert failed.total == 0

    scenario = _scenario("versioned-service-cve")
    response = {
        "report": {
            "findings": [
                {
                    "title": "OpenSSH issue",
                    "severity": "critical",
                    "affected": "OpenSSH 7.2p2",
                    "explanation": "CVE-2024-6387",
                    "remediation": "upgrade",
                    "evidence": "7.2p2",
                    "cves": ["CVE-2024-6387"],
                }
            ],
            "attack_chains": [],
        },
        "error": None,
    }
    score = score_response("wrong", "model", scenario, response)
    assert score.components["cve_correctness"] == 0
    assert score.components["severity"] < 15


def test_scorer_rejects_semantically_unrelated_finding_and_prose_cve() -> None:
    scenario = _scenario("deprecated-tls")
    response = {
        "report": {
            "summary": "wrong",
            "findings": [
                {
                    "title": "Unrelated SQL injection",
                    "severity": "medium",
                    "affected": "https endpoint",
                    "explanation": (
                        "Claims SQL injection while mentioning TLS 1.0 and CVE-2099-9999"
                    ),
                    "remediation": "Disable TLS 1.0 and enable TLS 1.2 or TLS 1.3",
                    "evidence": "TLSv1.0 accepted; 3DES",
                    "cves": [],
                }
            ],
            "attack_chains": [],
        },
        "error": None,
    }
    score = score_response("wrong-topic", "model", scenario, response)
    assert score.components["issue_coverage"] == 0
    assert score.components["cve_correctness"] == 0
    assert score.total < 50
