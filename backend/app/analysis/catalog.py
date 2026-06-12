"""The curated OpenRouter model menu, shared by the API and the worker backstop.

Kept separate from the API router so the worker can pick a default analysis model
without importing the FastAPI layer. Any OpenRouter model id can also be used
directly; this is just the dropdown the UI shows.
"""

from __future__ import annotations

from app.analysis.schema import ModelOption

MODEL_OPTIONS = [
    # Flash is first so it's the default for both the UI dropdown and the worker
    # backstop (DEFAULT_MODEL_ID) — fast + cheap for the common case.
    ModelOption(id="deepseek/deepseek-v4-flash", label="Deepseek V4 Flash"),
    ModelOption(id="deepseek/deepseek-v4-pro", label="Deepseek V4 Pro"),
    ModelOption(id="openai/gpt-4o-mini", label="GPT-4o mini"),
    ModelOption(id="qwen/qwen3.7-plus", label="Qwen 3.7 Plus"),
    ModelOption(id="qwen/qwen3.6-27b", label="Qwen 3.6 27B"),
    ModelOption(id="anthropic/claude-opus-4.8", label="Claude Opus 4.8"),
]

#: Model the worker uses when it auto-analyzes a completed scan headlessly.
DEFAULT_MODEL_ID = MODEL_OPTIONS[0].id
