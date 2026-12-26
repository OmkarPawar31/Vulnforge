from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import jwt


def create_access_token(
    *, subject: str, role: str, secret: str, issuer: str, audience: str, lifetime_hours: int
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": subject,
        "role": role,
        "iss": issuer,
        "aud": audience,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=lifetime_hours)).timestamp()),
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(*, token: str, secret: str, issuer: str, audience: str) -> dict[str, Any]:
    return jwt.decode(token, secret, algorithms=["HS256"], issuer=issuer, audience=audience)
