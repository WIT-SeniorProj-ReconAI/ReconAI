"""Pydantic request/response schemas for the API.

Intentionally small — just enough to register a target, queue a scan, and read
back raw results. Extend these as the API surface grows.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class TargetCreate(BaseModel):
    host: str = Field(min_length=1, description="IP or domain to scan")
    auth_proof: str = Field(min_length=1, description="Proof of authorization to scan this host")

    @field_validator("host", "auth_proof")
    @classmethod
    def _strip_nonblank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


class TargetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    host: str
    auth_proof: str
    is_active: bool


class ScanCreate(BaseModel):
    target_id: uuid.UUID


class ScanOut(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    host: str
    status: str
    queued_at: datetime | None = None
    started_at: datetime | None
    completed_at: datetime | None
    # Live progress + AI-analysis lifecycle (see app/models/scan.py).
    modules_total: int | None = None
    modules_done: int = 0
    analysis_status: str = "none"


class ScanResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    module: str
    raw_output: dict[str, Any]


class AuthRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=8)

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, value: str) -> str:
        value = value.strip().lower()
        if "@" not in value:
            raise ValueError("invalid email")
        return value


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: str
    default_model_id: str | None = None


class UserPreferencesUpdate(BaseModel):
    default_model_id: str | None = Field(default=None, min_length=1)


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=8)
    new_password: str = Field(min_length=8)


class AuthOut(BaseModel):
    user: UserOut
    access_token: str
    token_type: str = "bearer"
