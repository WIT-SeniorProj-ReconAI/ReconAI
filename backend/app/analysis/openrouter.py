"""Thin OpenRouter client (OpenAI-compatible) for the analysis PoC.

OpenRouter exposes one OpenAI-compatible endpoint for many models, so swapping
models is just changing the ``model`` string — ideal for comparing models.
"""

from __future__ import annotations

from typing import Any

from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam

from app.core.config import settings


class OpenRouterError(RuntimeError):
    pass


# Ask OpenRouter to include the actual generation cost (USD) in the usage object
# (board #18). Sent via extra_body; providers that don't support it just ignore it.
USAGE_ACCOUNTING = {"usage": {"include": True}}


def build_client() -> AsyncOpenAI:
    if not settings.openrouter_api_key:
        raise OpenRouterError("OPENROUTER_API_KEY is not configured")
    return AsyncOpenAI(
        base_url=settings.openrouter_base_url,
        api_key=settings.openrouter_api_key,
        default_headers={"X-Title": "ReconAI"},
    )


def usage_to_dict(usage: Any) -> dict[str, Any] | None:
    """Normalize an OpenAI usage object to a dict, preserving OpenRouter's ``cost``.

    The OpenAI SDK keeps unknown fields (like OpenRouter's ``cost``) in
    ``model_extra``; surface it as a top-level ``cost`` so cost-per-scan tracking
    works regardless of SDK version.
    """
    if usage is None:
        return None
    data = usage.model_dump()
    if "cost" not in data:
        cost = getattr(usage, "cost", None)
        if cost is None:
            cost = (getattr(usage, "model_extra", None) or {}).get("cost")
        if cost is not None:
            data["cost"] = cost
    return data


async def complete(model: str, system: str, user: str) -> tuple[str, dict[str, Any] | None]:
    """Run one chat completion, returning ``(content, usage)``.

    Asks for a JSON object response; some models reject ``response_format``, so
    we retry without it (the prompt still demands JSON either way).
    """
    client = build_client()
    messages: list[ChatCompletionMessageParam] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    try:
        resp = await client.chat.completions.create(
            model=model,
            messages=messages,
            response_format={"type": "json_object"},
            temperature=0.2,
            extra_body=USAGE_ACCOUNTING,
        )
    except Exception:
        resp = await client.chat.completions.create(
            model=model, messages=messages, temperature=0.2, extra_body=USAGE_ACCOUNTING
        )

    content = resp.choices[0].message.content or "" if resp.choices else ""
    usage = usage_to_dict(resp.usage)
    return content, usage
