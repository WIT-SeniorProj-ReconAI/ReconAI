"""Parser tests for the WhatWeb web_fingerprint module — fixture-driven."""

from __future__ import annotations

import json

from app.scanning.modules.web_fingerprint import parse_whatweb_json

WHATWEB_JSON = json.dumps(
    [
        {
            "target": "http://10.0.0.5:3000",
            "http_status": 200,
            "plugins": {
                "HTTPServer": {"string": ["Express"]},
                "X-Powered-By": {"string": ["Express"]},
                "JQuery": {"version": ["3.6.0"]},
                "HTML5": {},
            },
        }
    ]
)


def test_parses_server_and_plugins() -> None:
    findings = parse_whatweb_json(WHATWEB_JSON, "10.0.0.5", 3000, "tcp")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.module == "web_fingerprint"
    assert finding.target.port == 3000
    assert finding.service.name == "Express"
    assert "Express" in (finding.service.banner or "")
    assert finding.evidence["plugins"]["JQuery"] == ["3.6.0"]
    assert finding.evidence["http_status"] == 200


def test_accepts_single_object_not_just_array() -> None:
    one = json.dumps({"target": "http://h:80", "http_status": 200, "plugins": {}})
    findings = parse_whatweb_json(one, "h", 80, "tcp")
    assert len(findings) == 1
    assert findings[0].service.name is None


def test_empty_or_malformed_output_is_safe() -> None:
    assert parse_whatweb_json("", "h", 80, "tcp") == []
    assert parse_whatweb_json("not json", "h", 80, "tcp") == []
