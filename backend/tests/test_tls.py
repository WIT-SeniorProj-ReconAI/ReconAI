"""Parser tests for the sslyze tls module — fixture-driven, no sslyze import needed."""

from __future__ import annotations

import json
from typing import Any


def _accepted(names: list[str]) -> dict[str, Any]:
    suites = [{"cipher_suite": {"name": n}} for n in names]
    return {"status": "COMPLETED", "result": {"accepted_cipher_suites": suites}}


SSLYZE_JSON = json.dumps(
    {
        "server_scan_results": [
            {
                "server_location": {"hostname": "example.com", "port": 443},
                "scan_result": {
                    "ssl_2_0_cipher_suites": _accepted([]),
                    "ssl_3_0_cipher_suites": _accepted([]),
                    "tls_1_0_cipher_suites": _accepted(["TLS_RSA_WITH_AES_128_CBC_SHA"]),
                    "tls_1_1_cipher_suites": _accepted([]),
                    "tls_1_2_cipher_suites": _accepted(["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]),
                    "tls_1_3_cipher_suites": _accepted(["TLS_AES_128_GCM_SHA256"]),
                    "certificate_info": {
                        "status": "COMPLETED",
                        "result": {
                            "certificate_deployments": [
                                {
                                    "received_certificate_chain": [
                                        {
                                            "subject": {"rfc4514_string": "CN=example.com"},
                                            "not_valid_after": "2026-01-01T00:00:00",
                                            "not_valid_before": "2025-01-01T00:00:00",
                                        }
                                    ]
                                }
                            ]
                        },
                    },
                },
            }
        ]
    }
)


def test_reports_supported_and_deprecated_protocols() -> None:
    from app.scanning.modules.tls import parse_sslyze_json

    findings = parse_sslyze_json(SSLYZE_JSON, "example.com", 443)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.module == "tls"
    assert finding.target.port == 443
    assert finding.evidence["supported_protocols"] == ["TLS 1.0", "TLS 1.2", "TLS 1.3"]
    assert finding.evidence["deprecated_protocols"] == ["TLS 1.0"]


def test_extracts_certificate_summary() -> None:
    from app.scanning.modules.tls import parse_sslyze_json

    cert = parse_sslyze_json(SSLYZE_JSON, "example.com", 443)[0].evidence["certificate"]
    assert cert["subject"] == "CN=example.com"
    assert cert["not_valid_after"] == "2026-01-01T00:00:00"


def test_empty_or_malformed_output_is_safe() -> None:
    from app.scanning.modules.tls import parse_sslyze_json

    assert parse_sslyze_json("", "h", 443) == []
    assert parse_sslyze_json("nope", "h", 443) == []
    assert parse_sslyze_json(json.dumps({"server_scan_results": []}), "h", 443) == []
