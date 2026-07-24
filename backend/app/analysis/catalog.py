"""The curated OpenRouter model menu, shared by the API and the worker backstop.

Kept separate from the API router so the worker can pick a default analysis model
without importing the FastAPI layer. Any OpenRouter model id can also be used
directly; this is just the dropdown the UI shows.
"""

from __future__ import annotations

from app.analysis.schema import ModelOption

MODEL_OPTIONS = [
    # Grouped by lab; models within each lab move from lighter to stronger.
    ModelOption(id="anthropic/claude-haiku-4.5", label="Claude Haiku 4.5", lab="Anthropic"),
    ModelOption(id="anthropic/claude-sonnet-4.6", label="Claude Sonnet 4.6", lab="Anthropic"),
    ModelOption(id="anthropic/claude-sonnet-5", label="Claude Sonnet 5", lab="Anthropic"),
    ModelOption(id="anthropic/claude-opus-4.8", label="Claude Opus 4.8", lab="Anthropic"),
    ModelOption(id="anthropic/claude-opus-5", label="Claude Opus 5", lab="Anthropic"),
    ModelOption(id="deepseek/deepseek-v4-flash", label="Deepseek V4 Flash", lab="DeepSeek"),
    ModelOption(id="deepseek/deepseek-v4-pro", label="Deepseek V4 Pro", lab="DeepSeek"),
    ModelOption(id="google/gemini-2.5-flash", label="Gemini 2.5 Flash", lab="Google"),
    ModelOption(id="moonshotai/kimi-k3", label="Kimi K3", lab="Moonshot AI"),
    ModelOption(id="openai/gpt-4o-mini", label="GPT-4o Mini", lab="OpenAI"),
    ModelOption(id="openai/gpt-4.1-mini", label="GPT-4.1 Mini", lab="OpenAI", is_default=True),
    ModelOption(id="openai/gpt-5-mini", label="GPT-5 Mini", lab="OpenAI"),
    ModelOption(id="openai/gpt-5.6-luna", label="GPT-5.6 Luna", lab="OpenAI"),
    ModelOption(id="openai/gpt-5.6-terra", label="GPT-5.6 Terra", lab="OpenAI"),
    ModelOption(id="openai/gpt-5.6-sol", label="GPT-5.6 Sol", lab="OpenAI"),
    ModelOption(id="qwen/qwen3.6-27b", label="Qwen 3.6 27B", lab="Qwen"),
    ModelOption(id="qwen/qwen3.7-plus", label="Qwen 3.7 Plus", lab="Qwen"),
]

#: Model the worker uses when it auto-analyzes a completed scan headlessly.
DEFAULT_MODEL_ID = next(
    (model.id for model in MODEL_OPTIONS if model.is_default), MODEL_OPTIONS[0].id
)
