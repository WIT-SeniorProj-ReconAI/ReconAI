"""Parser tests for the Nikto web_vuln module — fixture-driven."""

from __future__ import annotations

import json

from app.scanning.modules.web_vuln import parse_nikto_json

NIKTO_JSON = json.dumps(
    {
        "host": "10.0.0.5",
        "ip": "10.0.0.5",
        "port": "3000",
        "vulnerabilities": [
            {
                "id": "999957",
                "method": "GET",
                "url": "/",
                "msg": "The X-Content-Type-Options header is not set.",
                "OSVDB": "0",
            },
            {
                "id": "999103",
                "method": "GET",
                "url": "/robots.txt",
                "msg": "robots.txt contains 1 entry.",
            },
        ],
    }
)


def test_one_finding_per_vulnerability() -> None:
    findings = parse_nikto_json(NIKTO_JSON, "10.0.0.5", 3000, "tcp")
    assert len(findings) == 2
    assert all(f.module == "web_vuln" for f in findings)
    assert all(f.target.port == 3000 for f in findings)

    first = findings[0]
    assert first.evidence["id"] == "999957"
    assert first.evidence["method"] == "GET"
    assert "X-Content-Type-Options" in first.evidence["message"]


def test_handles_list_wrapped_report() -> None:
    wrapped = json.dumps([json.loads(NIKTO_JSON)])
    findings = parse_nikto_json(wrapped, "10.0.0.5", 3000, "tcp")
    assert len(findings) == 2


def test_empty_or_malformed_output_is_safe() -> None:
    assert parse_nikto_json("", "h", 80, "tcp") == []
    assert parse_nikto_json("<<not json>>", "h", 80, "tcp") == []
    assert parse_nikto_json(json.dumps({"host": "h"}), "h", 80, "tcp") == []
