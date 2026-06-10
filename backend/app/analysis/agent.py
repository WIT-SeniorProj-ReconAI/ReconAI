"""Agentic CVE lookup: let the model call a `search_cves` tool while analyzing.

The model is given the scan findings plus a `search_cves` tool backed by the
NVD. It decides which services to look up, we run the lookups, feed the real CVE
data back, and it produces the final structured report grounded in actual CVEs.
Falls back to a plain completion if the model doesn't support tool calling.
"""

from __future__ import annotations

import json
from typing import Any, cast

from openai.types.chat import ChatCompletionMessageParam, ChatCompletionToolParam

from app.analysis.cve import search_cves
from app.analysis.openrouter import build_client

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
            "properties": {
                "query": {"type": "string", "description": "service name and version"}
            },
            "required": ["query"],
        },
    },
}

MAX_ROUNDS = 4


def _add_usage(total: dict[str, Any] | None, more: dict[str, Any] | None) -> dict[str, Any] | None:
    if more is None:
        return total
    if total is None:
        return dict(more)
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        a, b = total.get(key), more.get(key)
        if isinstance(a, int | float) and isinstance(b, int | float):
            total[key] = a + b
    return total


async def analyze_with_cve_lookup(
    model: str, system: str, user: str
) -> tuple[str, dict[str, Any] | None, list[str]]:
    """Run the tool loop, returning ``(final_content, usage, queries_searched)``."""
    client = build_client()
    messages: list[ChatCompletionMessageParam] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    usage: dict[str, Any] | None = None
    queries: list[str] = []
    use_tools = True

    for _ in range(MAX_ROUNDS):
        try:
            if use_tools:
                resp = await client.chat.completions.create(
                    model=model, messages=messages, tools=[CVE_TOOL], temperature=0.2
                )
            else:
                resp = await client.chat.completions.create(
                    model=model, messages=messages, temperature=0.2
                )
        except Exception:  # noqa: BLE001 — model may reject tools; retry without them
            if use_tools:
                use_tools = False
                continue
            raise

        message = resp.choices[0].message
        usage = _add_usage(usage, resp.usage.model_dump() if resp.usage else None)

        tool_calls = message.tool_calls if use_tools else None
        if not tool_calls:
            return message.content or "", usage, queries

        # Only function tool-calls are ours (the SDK union also has "custom").
        function_calls = [tc for tc in tool_calls if tc.type == "function"]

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
            results = await search_cves(query) if query else []
            messages.append(
                cast(
                    ChatCompletionMessageParam,
                    {"role": "tool", "tool_call_id": tc.id, "content": json.dumps(results)},
                )
            )

    # Out of rounds — one final answer without tools.
    resp = await client.chat.completions.create(
        model=model, messages=messages, temperature=0.2
    )
    usage = _add_usage(usage, resp.usage.model_dump() if resp.usage else None)
    return resp.choices[0].message.content or "", usage, queries
