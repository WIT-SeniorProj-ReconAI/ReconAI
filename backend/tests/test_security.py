"""Auth security helper tests."""

from __future__ import annotations

import pytest

from app.core import security
from app.core.config import settings
from app.core.security import AuthError


def test_password_hash_verifies_and_rejects_wrong_password() -> None:
    password_hash = security.hash_password("correct horse battery staple")

    assert security.verify_password("correct horse battery staple", password_hash)
    assert not security.verify_password("wrong horse battery staple", password_hash)
    assert not security.verify_password("anything", "not-a-valid-hash")


def test_jwt_round_trip_and_signature_validation() -> None:
    token = security.create_access_token("user-id", csrf_token="csrf-token")

    payload = security.decode_access_token(token)

    assert payload["sub"] == "user-id"
    assert payload["csrf"] == "csrf-token"

    header, payload_part, signature = token.split(".")
    with pytest.raises(AuthError):
        security.decode_access_token(f"{header}.{payload_part}.{signature}tampered")


def test_expired_jwt_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "auth_token_expire_minutes", -1)
    token = security.create_access_token("user-id")

    with pytest.raises(AuthError):
        security.decode_access_token(token)


def test_email_normalization() -> None:
    assert security.normalize_email("  USER@Example.COM ") == "user@example.com"
