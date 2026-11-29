"""User authentication: bcrypt password hashing + JWT session tokens."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import bcrypt
import jwt

from app.config import settings
from compliance_shared.timeutil import utcnow

TOKEN_TTL = timedelta(hours=24)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except ValueError:
        return False


def create_token(*, user_id: str, email: str, role: str, org_id: str | None) -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "org_id": org_id,
        "exp": utcnow() + TOKEN_TTL,
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def decode_token(token: str) -> dict[str, Any] | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def bearer_payload(authorization: str) -> dict[str, Any] | None:
    """Decode an `Authorization: Bearer <jwt>` header value."""
    if not authorization.lower().startswith("bearer "):
        return None
    return decode_token(authorization[7:].strip())
