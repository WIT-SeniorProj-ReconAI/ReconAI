"""Agentic CVE lookup: let the model call a `search_cves` tool while analyzing.

The model is given the scan findings plus a `search_cves` tool backed by the
NVD. It decides which services to look up, we run the lookups, feed the real CVE
data back, and it produces the final structured report grounded in actual CVEs.
Falls back to a plain completion if the model doesn't support tool calling.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any, cast

from openai.types.chat import ChatCompletionMessageParam, ChatCompletionToolParam

from app.analysis.cve import search_cves
from app.analysis.openrouter import (
    OpenRouterError,
    build_client,
    complete_report_from_messages,
    merge_usage,
    request_extra_body,
    structured_report_response_format,
    usage_to_dict,
)

CVE_TOOL: ChatCompletionToolParam = {
    "type": "function",
    "function": {
        "name": "search_cves",
        "description": (
            "Search the NVD for real CVEs affecting a product/service. Pass the "
            "service name and version, e.g. 'OpenSSH 7.4' or 'Apache httpd 2.4.7'. "
            "Only cite CVE ids returned by this tool."
        ),
        "parameters": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "service name and version"}},
            "required": ["query"],
        },
    },
}

MAX_ROUNDS = 4


def _add_usage(total: dict[str, Any] | None, more: dict[str, Any] | None) -> dict[str, Any] | None:
    return merge_usage(total, more)


async def analyze_with_cve_lookup(
    model: str,
    system: str,
    user: str,
    *,
    search_fn: Any = None,
    max_tokens: int | None = None,
) -> tuple[str, dict[str, Any] | None, list[str]]:
    """Run the tool loop, returning ``(final_content, usage, queries_searched)``.

    ``search_fn`` lets authorized benchmark fixtures freeze tool data;
    production callers retain the live NVD default.
    """
    cve_search = search_fn or search_cves
    client = build_client()
    messages: list[ChatCompletionMessageParam] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    usage: dict[str, Any] | None = None
    queries: list[str] = []
    use_tools = True

    for _ in range(MAX_ROUNDS):
        if not use_tools:
            break
        try:
            kwargs: dict[str, Any] = {
                "model": model,
                "messages": messages,
                "tools": [CVE_TOOL],
                "temperature": 0.2,
                "extra_body": request_extra_body(),
            }
            if max_tokens is not None:
                kwargs["max_tokens"] = max_tokens
            resp = await client.chat.completions.create(**kwargs)
        except Exception:  # noqa: BLE001 — model may reject tools; retry without them
            use_tools = False
            break

        message = resp.choices[0].message
        usage = _add_usage(usage, usage_to_dict(resp.usage))

        tool_calls = message.tool_calls
        if not tool_calls:
            break

        # Only function tool-calls are ours (the SDK union also has "custom").
        function_calls = [tc for tc in tool_calls if tc.type == "function"]
        if not function_calls:
            break

        # Echo the assistant's tool-call turn back, then answer each call.
        messages.append(
            cast(
                ChatCompletionMessageParam,
                {
                    "role": "assistant",
                    "content": message.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in function_calls
                    ],
                },
            )
        )
        for tc in function_calls:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            query = str(args.get("query", "")).strip()
            if query:
                queries.append(query)
            results = await cve_search(query) if query else []
            messages.append(
                cast(
                    ChatCompletionMessageParam,
                    {"role": "tool", "tool_call_id": tc.id, "content": json.dumps(results)},
                )
            )

    try:
        final_kwargs = {"max_tokens": max_tokens} if max_tokens is not None else {}
        content, final_usage = await complete_report_from_messages(model, messages, **final_kwargs)
    except OpenRouterError as exc:
        exc.usage = _add_usage(usage, exc.usage)
        raise
    usage = _add_usage(usage, final_usage)
    return content, usage, queries


async def stream_analysis(
    model: str, system: str, user: str, *, use_cve_tool: bool
) -> AsyncIterator[dict[str, Any]]:
    """Streaming variant of the analysis, yielding events as the model works.

    Same agentic CVE loop as :func:`analyze_with_cve_lookup`, but every model turn
    is streamed so the UI can show generation live. Yields:

    - ``{"type": "token", "text": ...}`` — a chunk of generated text.
    - ``{"type": "query", "query": ...}`` — a CVE search the model requested.
    - ``{"type": "final", "content": ..., "usage": ..., "queries": [...]}`` — once,
      at the end, with the full assembled answer.

    When ``use_cve_tool`` is False (or the model rejects tools) it's just a single
    streamed completion with no tool rounds.
    """
    client = build_client()
    messages: list[ChatCompletionMessageParam] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    usage: dict[str, Any] | None = None
    queries: list[str] = []
    use_tools = use_cve_tool

    for _ in range(MAX_ROUNDS):
        if not use_tools:
            break
        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": 0.2,
            "stream": True,
            "stream_options": {"include_usage": True},
            "extra_body": request_extra_body(),
        }
        if use_tools:
            kwargs["tools"] = [CVE_TOOL]
        try:
            stream = await client.chat.completions.create(**kwargs)
        except Exception:  # noqa: BLE001 — model may reject tools/streaming; retry plain
            if use_tools:
                use_tools = False
                continue
            raise

        content_parts: list[str] = []
        # Tool calls arrive as deltas keyed by index; accumulate id/name/args.
        tool_acc: dict[int, dict[str, str]] = {}
        async for chunk in stream:
            if chunk.usage is not None:
                usage = _add_usage(usage, usage_to_dict(chunk.usage))
            if not chunk.choices:
                continue
            delta = chunk.choices[0].delta
            if delta is None:
                continue
            if delta.content and not use_tools:
                content_parts.append(delta.content)
                yield {"type": "token", "text": delta.content}
            for tcd in delta.tool_calls or []:
                slot = tool_acc.setdefault(tcd.index, {"id": "", "name": "", "args": ""})
                if tcd.id:
                    slot["id"] = tcd.id
                if tcd.function and tcd.function.name:
                    slot["name"] += tcd.function.name
                if tcd.function and tcd.function.arguments:
                    slot["args"] += tcd.function.arguments

        content = "".join(content_parts)
        if use_tools and tool_acc:
            messages.append(
                cast(
                    ChatCompletionMessageParam,
                    {
                        "role": "assistant",
                        "content": content,
                        "tool_calls": [
                            {
                                "id": s["id"],
                                "type": "function",
                                "function": {"name": s["name"], "arguments": s["args"]},
                            }
                            for s in tool_acc.values()
                        ],
                    },
                )
            )
            for s in tool_acc.values():
                try:
                    args = json.loads(s["args"] or "{}")
                except json.JSONDecodeError:
                    args = {}
                query = str(args.get("query", "")).strip()
                if query:
                    queries.append(query)
                    yield {"type": "query", "query": query}
                results = await search_cves(query) if query else []
                messages.append(
                    cast(
                        ChatCompletionMessageParam,
                        {"role": "tool", "tool_call_id": s["id"], "content": json.dumps(results)},
                    )
                )
            continue

        break

    attempts = [
        {
            "response_format": structured_report_response_format(),
            "extra_body": request_extra_body(require_parameters=True),
        },
        {"response_format": {"type": "json_object"}, "extra_body": request_extra_body()},
        {"extra_body": request_extra_body()},
    ]
    last_error: Exception | None = None
    saw_empty = False
    for attempt in attempts:
        final_parts: list[str] = []
        try:
            stream = await client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=0.2,
                stream=True,
                stream_options={"include_usage": True},
                **attempt,
            )
        except Exception as exc:  # noqa: BLE001 - try the next response mode.
            last_error = exc
            continue
        async for chunk in stream:
            if chunk.usage is not None:
                usage = _add_usage(usage, usage_to_dict(chunk.usage))
            if chunk.choices and chunk.choices[0].delta and chunk.choices[0].delta.content:
                text = chunk.choices[0].delta.content
                final_parts.append(text)
                yield {"type": "token", "text": text}
        content = "".join(final_parts)
        if content.strip():
            yield {"type": "final", "content": content, "usage": usage, "queries": queries}
            return
        saw_empty = True

    if saw_empty:
        raise OpenRouterError("model returned an empty response")
    if last_error is not None:
        raise last_error
    raise OpenRouterError("model returned no choices")
