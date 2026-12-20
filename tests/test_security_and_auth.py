"""Unit tests for password hashing, JWT tokens, and Alembic migration head."""

from uuid import uuid4

import jwt
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from iam.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)


def test_password_hash_and_verify() -> None:
    hashed = hash_password("s3cret-pass")
    assert hashed != "s3cret-pass"
    assert verify_password("s3cret-pass", hashed) is True
    assert verify_password("wrong-pass", hashed) is False


def test_jwt_access_and_refresh_tokens() -> None:
    uid = uuid4()
    access, expires_in = create_access_token(
        user_id=uid,
        username="alice",
        is_superuser=False,
        roles=["viewer"],
        permissions=["lake:read"],
    )
    assert expires_in > 0
    claims = decode_token(access, expected_type="access")
    assert claims["sub"] == str(uid)
    assert claims["username"] == "alice"
    assert claims["permissions"] == ["lake:read"]

    refresh, jti, _exp = create_refresh_token(user_id=uid, username="alice")
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(refresh, expected_type="access")
    refresh_claims = decode_token(refresh, expected_type="refresh")
    assert refresh_claims["sub"] == str(uid)
    assert refresh_claims["jti"] == str(jti)


def test_alembic_single_head() -> None:
    script = ScriptDirectory.from_config(Config("alembic.ini"))
    assert script.get_heads() == ["0003_role_service_and_user_permissions"]
