"""Application configuration, loaded from environment variables / .env."""

from functools import lru_cache
from typing import Annotated

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        # Look in the repo root (../.env, for native dev run from backend/) and a
        # local backend/.env (which overrides). Real env vars still win over both.
        env_file=("../.env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str = "postgresql+asyncpg://reconai:reconai@localhost:5432/reconai"
    # NoDecode: don't JSON-decode the env value — the validator below splits a
    # comma-separated string (e.g. CORS_ORIGINS=a,b) itself.
    cors_origins: Annotated[list[str], NoDecode] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    # ---- LLM analysis (OpenRouter, OpenAI-compatible) ----
    openrouter_api_key: str | None = None
    openrouter_base_url: str = "https://openrouter.ai/api/v1"

    # ---- CVE lookup (NVD) ----
    # Optional, but recommended: NVD rate-limits anonymous callers to 5 req/30s.
    nvd_api_key: str | None = None

    # ---- Auth ----
    # Override in any non-local environment. Used to sign stateless JWTs.
    auth_jwt_secret: str = "dev-only-change-me"
    auth_token_expire_minutes: int = 720
    auth_cookie_secure: bool = False

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_cors_origins(cls, value: str | list[str]) -> list[str]:
        """Allow CORS_ORIGINS to be a comma-separated string in the environment."""
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
