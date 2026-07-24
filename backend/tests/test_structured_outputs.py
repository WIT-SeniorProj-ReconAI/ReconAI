"""Tests for OpenRouter structured-output request construction."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from app.analysis import agent, openrouter


class FakeUsage:
    def __init__(self, **data: Any) -> None:
        self.data = data

    def model_dump(self) -> dict[str, Any]:
        return dict(self.data)


def _response(content: str, usage: FakeUsage | None = None) -> SimpleNamespace:
    message = SimpleNamespace(content=content, tool_calls=None)
    return SimpleNamespace(choices=[SimpleNamespace(message=message)], usage=usage)


class FakeCompletions:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = responses
        self.calls: list[dict[str, Any]] = []

    async def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


class FakeClient:
    def __init__(self, responses: list[Any]) -> None:
        self.completions = FakeCompletions(responses)
        self.chat = SimpleNamespace(completions=self.completions)


class FakeStream:
    def __init__(self, chunks: list[Any]) -> None:
        self.chunks = chunks

    def __aiter__(self) -> FakeStream:
        return self

    async def __anext__(self) -> Any:
        if not self.chunks:
            raise StopAsyncIteration
        return self.chunks.pop(0)


def _stream_chunk(text: str | None = None, usage: FakeUsage | None = None) -> SimpleNamespace:
    choices = []
    if text is not None:
        delta = SimpleNamespace(content=text, tool_calls=None)
        choices = [SimpleNamespace(delta=delta)]
    return SimpleNamespace(choices=choices, usage=usage)


def test_structured_report_response_format_is_strict() -> None:
    response_format = openrouter.structured_report_response_format()
    schema = response_format["json_schema"]["schema"]
    finding = schema["properties"]["findings"]["items"]
    chain = schema["properties"]["attack_chains"]["items"]

    assert response_format["type"] == "json_schema"
    assert response_format["json_schema"]["strict"] is True
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["summary", "overall_risk", "findings", "attack_chains"]
    assert finding["additionalProperties"] is False
    assert "severity" in finding["required"]
    assert finding["properties"]["severity"]["enum"] == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    assert chain["additionalProperties"] is False


def test_usage_aggregation_keeps_partial_cost_telemetry() -> None:
    usage = agent._add_usage({"prompt_tokens": 2}, {"completion_tokens": 3, "cost": 0.2})
    assert usage == {"prompt_tokens": 2, "completion_tokens": 3, "cost": 0.2}
    usage = agent._add_usage(usage, {"prompt_tokens": 4})
    assert usage == {"prompt_tokens": 6, "completion_tokens": 3, "cost": 0.2}


def test_structured_request_requires_supported_provider_parameters() -> None:
    extra_body = openrouter.request_extra_body(require_parameters=True)

    assert extra_body["usage"] == {"include": True}
    assert extra_body["provider"] == {"require_parameters": True}


@pytest.mark.asyncio
async def test_complete_falls_back_from_structured_to_json_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeClient(
        [
            RuntimeError("structured outputs unsupported"),
            _response('{"summary":"ok","overall_risk":"info","findings":[],"attack_chains":[]}'),
        ]
    )
    monkeypatch.setattr(openrouter, "build_client", lambda: fake)

    content, _usage = await openrouter.complete("test/model", "system", "user")

    assert json.loads(content)["summary"] == "ok"
    assert fake.completions.calls[0]["response_format"]["type"] == "json_schema"
    assert fake.completions.calls[0]["extra_body"]["provider"] == {"require_parameters": True}
    assert fake.completions.calls[1]["response_format"] == {"type": "json_object"}
    assert "provider" not in fake.completions.calls[1]["extra_body"]


@pytest.mark.asyncio
async def test_complete_falls_back_from_empty_structured_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeClient(
        [
            _response("", FakeUsage(prompt_tokens=2, completion_tokens=1, cost=0.5)),
            _response(
                '{"summary":"ok","overall_risk":"info","findings":[],"attack_chains":[]}',
                FakeUsage(prompt_tokens=3, completion_tokens=4, cost=0.1),
            ),
        ]
    )
    monkeypatch.setattr(openrouter, "build_client", lambda: fake)

    content, usage = await openrouter.complete("test/model", "system", "user", max_tokens=4000)

    assert json.loads(content)["summary"] == "ok"
    assert usage == {"prompt_tokens": 5, "completion_tokens": 5, "cost": 0.6}
    assert len(fake.completions.calls) == 2
    assert all(call["max_tokens"] == 4000 for call in fake.completions.calls)
    assert fake.completions.calls[1]["response_format"] == {"type": "json_object"}


@pytest.mark.asyncio
async def test_complete_raises_when_all_response_modes_are_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeClient([_response(""), _response(""), _response("")])
    monkeypatch.setattr(openrouter, "build_client", lambda: fake)

    with pytest.raises(openrouter.OpenRouterError, match="empty response"):
        await openrouter.complete("test/model", "system", "user")


@pytest.mark.asyncio
async def test_complete_report_from_messages_uses_structured_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeClient(
        [_response('{"summary":"ok","overall_risk":"info","findings":[],"attack_chains":[]}')]
    )
    monkeypatch.setattr(openrouter, "build_client", lambda: fake)

    await openrouter.complete_report_from_messages("test/model", [{"role": "user", "content": "u"}])

    call = fake.completions.calls[0]
    assert call["response_format"]["type"] == "json_schema"
    assert call["response_format"]["json_schema"]["strict"] is True
    assert call["extra_body"]["provider"] == {"require_parameters": True}
    assert "tools" not in call


@pytest.mark.asyncio
async def test_cve_tool_rounds_do_not_request_structured_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tool_call = SimpleNamespace(
        type="function",
        id="call_1",
        function=SimpleNamespace(name="search_cves", arguments='{"query":"OpenSSH 7.4"}'),
    )
    tool_message = SimpleNamespace(content="", tool_calls=[tool_call])
    done_message = SimpleNamespace(content="", tool_calls=None)
    fake = FakeClient(
        [
            SimpleNamespace(
                choices=[SimpleNamespace(message=tool_message)],
                usage=FakeUsage(prompt_tokens=1, completion_tokens=1, total_tokens=2),
            ),
            SimpleNamespace(
                choices=[SimpleNamespace(message=done_message)],
                usage=FakeUsage(prompt_tokens=2, completion_tokens=1, total_tokens=3),
            ),
        ]
    )
    captured_messages: list[dict[str, Any]] = []

    async def fake_search(query: str) -> list[dict[str, str]]:
        return [{"id": "CVE-2020-0001", "query": query}]

    async def fake_final(model: str, messages: list[dict[str, Any]]) -> tuple[str, dict[str, Any]]:
        captured_messages.extend(messages)
        return (
            '{"summary":"ok","overall_risk":"info","findings":[],"attack_chains":[]}',
            {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
        )

    monkeypatch.setattr(agent, "build_client", lambda: fake)
    monkeypatch.setattr(agent, "search_cves", fake_search)
    monkeypatch.setattr(agent, "complete_report_from_messages", fake_final)

    _content, usage, queries = await agent.analyze_with_cve_lookup("test/model", "system", "user")

    assert queries == ["OpenSSH 7.4"]
    assert usage == {"prompt_tokens": 6, "completion_tokens": 3, "total_tokens": 9}
    assert all("response_format" not in call for call in fake.completions.calls)
    assert all("tools" in call for call in fake.completions.calls)
    assert any(message["role"] == "tool" for message in captured_messages)


@pytest.mark.asyncio
async def test_tool_usage_survives_final_provider_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    done_message = SimpleNamespace(content="", tool_calls=None)
    fake = FakeClient(
        [
            SimpleNamespace(
                choices=[SimpleNamespace(message=done_message)],
                usage=FakeUsage(prompt_tokens=2, completion_tokens=1, cost=0.2),
            )
        ]
    )

    async def failed_final(*args: Any, **kwargs: Any):
        raise openrouter.OpenRouterError("provider failed")

    monkeypatch.setattr(agent, "build_client", lambda: fake)
    monkeypatch.setattr(agent, "complete_report_from_messages", failed_final)

    with pytest.raises(openrouter.OpenRouterError) as exc_info:
        await agent.analyze_with_cve_lookup("test/model", "system", "user")
    assert exc_info.value.usage["cost"] == 0.2


@pytest.mark.asyncio
async def test_stream_without_cve_tool_goes_directly_to_structured_final(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeClient(
        [
            FakeStream(
                [
                    _stream_chunk('{"summary":"ok",'),
                    _stream_chunk('"overall_risk":"info","findings":[],"attack_chains":[]}'),
                    _stream_chunk(
                        usage=FakeUsage(prompt_tokens=2, completion_tokens=3, total_tokens=5)
                    ),
                ]
            )
        ]
    )
    monkeypatch.setattr(agent, "build_client", lambda: fake)

    events = [
        event
        async for event in agent.stream_analysis("test/model", "system", "user", use_cve_tool=False)
    ]

    assert [event["type"] for event in events] == ["token", "token", "final"]
    assert len(fake.completions.calls) == 1
    call = fake.completions.calls[0]
    assert call["response_format"]["type"] == "json_schema"
    assert call["extra_body"]["provider"] == {"require_parameters": True}
    assert events[-1]["usage"] == {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}


@pytest.mark.asyncio
async def test_stream_retries_empty_structured_final(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeClient(
        [
            FakeStream(
                [
                    _stream_chunk(
                        usage=FakeUsage(prompt_tokens=1, completion_tokens=0, total_tokens=1)
                    )
                ]
            ),
            FakeStream(
                [
                    _stream_chunk(
                        '{"summary":"ok","overall_risk":"info","findings":[],"attack_chains":[]}'
                    )
                ]
            ),
        ]
    )
    monkeypatch.setattr(agent, "build_client", lambda: fake)

    events = [
        event
        async for event in agent.stream_analysis("test/model", "system", "user", use_cve_tool=False)
    ]

    assert events[-1]["type"] == "final"
    assert json.loads(events[-1]["content"])["summary"] == "ok"
    assert len(fake.completions.calls) == 2
    assert fake.completions.calls[1]["response_format"] == {"type": "json_object"}
