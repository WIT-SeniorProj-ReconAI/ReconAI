"""Tests for the curated LLM model catalog."""

from __future__ import annotations

from app.analysis.catalog import DEFAULT_MODEL_ID, MODEL_OPTIONS


def test_default_model_is_explicit_and_present() -> None:
    defaults = [model for model in MODEL_OPTIONS if model.is_default]

    assert [model.id for model in defaults] == ["openai/gpt-4.1-mini"]
    assert DEFAULT_MODEL_ID == "openai/gpt-4.1-mini"


def test_model_catalog_exposes_lab_groups() -> None:
    by_id = {model.id: model for model in MODEL_OPTIONS}

    assert by_id["anthropic/claude-sonnet-4.6"].lab == "Anthropic"
    assert by_id["anthropic/claude-sonnet-5"].lab == "Anthropic"
    assert by_id["anthropic/claude-opus-5"].label == "Claude Opus 5"
    assert by_id["moonshotai/kimi-k3"].lab == "Moonshot AI"
    assert not any("qwen3.8" in model.id.lower() for model in MODEL_OPTIONS)
    assert by_id["openai/gpt-5.6-luna"].label == "GPT-5.6 Luna"
    assert by_id["openai/gpt-5.6-terra"].label == "GPT-5.6 Terra"
    assert by_id["openai/gpt-5.6-sol"].label == "GPT-5.6 Sol"
    assert all(model.lab for model in MODEL_OPTIONS)
