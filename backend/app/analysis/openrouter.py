"""Thin OpenRouter client (OpenAI-compatible) for the analysis PoC.

OpenRouter exposes one OpenAI-compatible endpoint for many models, so swapping
models is just changing the ``model`` string — ideal for comparing models.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from openai import AsyncOpenAI
from openai.types.chat import ChatCompletionMessageParam

from app.analysis.schema import SEVERITIES
from app.core.config import settings


class OpenRouterError(RuntimeError):
    """Provider failure that may still carry billable usage telemetry."""

    def __init__(self, message: str, usage: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.usage = usage


# Ask OpenRouter to include the actual generation cost (USD) in the usage object
# (board #18). Sent via extra_body; providers that don't support it just ignore it.
USAGE_ACCOUNTING = {"usage": {"include": True}}


ANALYSIS_REPORT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "summary": {
            "type": "string",
            "description": "A 2-4 sentence executive summary rendered as Markdown.",
        },
        "overall_risk": {
            "type": ["string", "null"],
            "enum": [*SEVERITIES, None],
            "description": "The overall risk level for the target.",
        },
        "findings": {
            "type": "array",
            "description": "Prioritized security findings, most severe first.",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "title": {"type": "string", "description": "Short finding title."},
                    "severity": {
                        "type": "string",
                        "enum": list(SEVERITIES),
                        "description": "Finding severity.",
                    },
                    "affected": {
                        "type": ["string", "null"],
                        "description": "Affected host, port, or service.",
                    },
                    "explanation": {
                        "type": "string",
                        "description": "Plain-English explanation of the risk.",
                    },
                    "remediation": {
                        "type": "string",
                        "description": "Concrete remediation guidance.",
                    },
                    "evidence": {
                        "type": ["string", "null"],
                        "description": "The scanner evidence supporting the finding.",
                    },
                    "cves": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Applicable CVE identifiers, or an empty array.",
                    },
                },
                "required": [
                    "title",
                    "severity",
                    "affected",
                    "explanation",
                    "remediation",
                    "evidence",
                    "cves",
                ],
            },
        },
        "attack_chains": {
            "type": "array",
            "description": "Realistic attack paths that combine multiple findings.",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "title": {"type": "string", "description": "Short attack-chain title."},
                    "narrative": {
                        "type": "string",
                        "description": "Markdown narrative explaining the attack path.",
                    },
                },
                "required": ["title", "narrative"],
            },
        },
    },
    "required": ["summary", "overall_risk", "findings", "attack_chains"],
}


def build_client() -> AsyncOpenAI:
    if not settings.openrouter_api_key:
        raise OpenRouterError("OPENROUTER_API_KEY is not configured")
    return AsyncOpenAI(
        base_url=settings.openrouter_base_url,
        api_key=settings.openrouter_api_key,
        default_headers={"X-Title": "ReconAI"},
    )


def structured_report_response_format() -> dict[str, Any]:
    """OpenRouter structured-output request for the analysis report schema."""
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "reconai_analysis_report",
            "strict": True,
            "schema": deepcopy(ANALYSIS_REPORT_JSON_SCHEMA),
        },
    }


def request_extra_body(*, require_parameters: bool = False) -> dict[str, Any]:
    """OpenRouter-specific request body extras shared by all analysis calls."""
    body = deepcopy(USAGE_ACCOUNTING)
    if require_parameters:
        body["provider"] = {"require_parameters": True}
    return body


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


def merge_usage(total: dict[str, Any] | None, more: dict[str, Any] | None) -> dict[str, Any] | None:
    """Add numeric token/cost fields without dropping later partial telemetry."""
    if more is None:
        return total
    if total is None:
        return dict(more)
    for key in ("prompt_tokens", "completion_tokens", "total_tokens", "cost"):
        value = more.get(key)
        if isinstance(value, int | float):
            previous = total.get(key)
            total[key] = (previous if isinstance(previous, int | float) else 0) + value
    return total


def _message_content_text(message: Any) -> str:
    """Return assistant text across SDK/provider content shapes."""
    content = getattr(message, "content", None)
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                text = item.get("text")
            else:
                text = getattr(item, "text", None)
            if isinstance(text, str):
                parts.append(text)
        return "".join(parts)
    return ""


def _completion_content(resp: Any) -> str:
    if not getattr(resp, "choices", None):
        return ""
    return _message_content_text(resp.choices[0].message)


async def _complete_with_fallbacks(
    client: AsyncOpenAI,
    model: str,
    messages: list[ChatCompletionMessageParam],
    *,
    max_tokens: int | None = None,
) -> tuple[str, dict[str, Any] | None]:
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
    usage: dict[str, Any] | None = None
    for attempt in attempts:
        request = dict(attempt)
        if max_tokens is not None:
            request["max_tokens"] = max_tokens
        try:
            resp = await client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=0.2,
                **request,
            )
        except Exception as exc:  # noqa: BLE001 - try the next response mode.
            last_error = exc
            continue
        usage = merge_usage(usage, usage_to_dict(resp.usage))
        content = _completion_content(resp)
        if content.strip():
            return content, usage
        saw_empty = True

    if saw_empty:
        raise OpenRouterError("model returned an empty response", usage=usage)
    if last_error is not None:
        raise OpenRouterError(str(last_error), usage=usage) from last_error
    raise OpenRouterError("model returned no choices")


async def complete(
    model: str, system: str, user: str, *, max_tokens: int | None = None
) -> tuple[str, dict[str, Any] | None]:
    """Run one chat completion, returning ``(content, usage)``.

    Asks OpenRouter for a strict structured output first. Some model/provider
    combinations do not support that parameter, so we fall back to JSON object
    mode and finally to a plain completion. Empty successful responses are also
    retried with the next mode because some providers accept a parameter but
    return no assistant text for it.
    """
    client = build_client()
    messages: list[ChatCompletionMessageParam] = [
        {"role": "system", "content": system},
        {"role": "user", "content": user},
    ]
    return await _complete_with_fallbacks(client, model, messages, max_tokens=max_tokens)


async def complete_report_from_messages(
    model: str,
    messages: list[ChatCompletionMessageParam],
    *,
    max_tokens: int | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """Generate the final report from an existing conversation.

    Used after CVE tool lookups, where the final answer should be schema-bound
    but the previous turns must stay available as context.
    """
    client = build_client()
    return await _complete_with_fallbacks(client, model, messages, max_tokens=max_tokens)
