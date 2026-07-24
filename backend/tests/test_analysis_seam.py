from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest

from app.analysis import service


@pytest.mark.asyncio
async def test_analyze_findings_uses_prompt_parser_usage_cost_and_response_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured = {}

    async def fake_complete(model: str, system: str, user: str):
        captured.update(model=model, system=system, user=user)
        return (
            "prefix {'summary':'ok','overall_risk':'low','findings':[],'attack_chains':[],} suffix",
            {"prompt_tokens": 12, "completion_tokens": 8, "cost": 0.012},
        )

    monkeypatch.setattr(service, "complete", fake_complete)
    response = await service.analyze_findings(
        "seam.example.test",
        [
            {
                "module": "tls",
                "target": "seam.example.test",
                "service": {"name": "https"},
                "evidence": "test",
            }
        ],
        "test/model",
        lookup_cves=False,
    )

    assert captured["model"] == "test/model"
    assert "seam.example.test" in captured["user"]
    assert response.report is not None and response.report.summary == "ok"
    assert response.usage["prompt_tokens"] == 12
    assert response.cost_usd == 0.012


@pytest.mark.asyncio
async def test_analyze_findings_injects_frozen_cve_functions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen = {}

    async def search(query: str):
        return []

    async def verify(cve: str):
        return True, {}

    async def fake_agent(model: str, system: str, user: str, *, search_fn=None):
        seen["search"] = search_fn
        return (
            '{"summary":"ok","overall_risk":"info","findings":[],"attack_chains":[]}',
            {"cost": 0.01},
            [],
        )

    monkeypatch.setattr(service, "analyze_with_cve_lookup", fake_agent)
    response = await service.analyze_findings(
        "tools.example.test", [], "test/model", True, cve_search=search, cve_verify=verify
    )
    assert seen["search"] is search
    assert response.report is not None


@pytest.mark.asyncio
async def test_analyze_scan_loads_then_delegates_to_db_free_seam(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = SimpleNamespace(
        target_host_snapshot="snapshot.example.test",
        target=SimpleNamespace(host="fallback.example.test"),
    )
    findings = [{"module": "tls"}]
    expected = object()

    async def fake_load(session, scan_id):
        return scan, findings

    async def fake_analyze(host, loaded_findings, model, lookup):
        assert (host, loaded_findings, model, lookup) == (
            "snapshot.example.test",
            findings,
            "test/model",
            False,
        )
        return expected

    monkeypatch.setattr(service, "_load_scan_and_findings", fake_load)
    monkeypatch.setattr(service, "analyze_findings", fake_analyze)
    result = await service.analyze_scan(object(), uuid.uuid4(), "test/model", False)
    assert result is expected
