from __future__ import annotations

import pytest
from httpx import AsyncClient

_TARGET_PAYLOAD = {
    "name": "x",
    "kind": "ip",
    "value": "172.28.0.10",
    "attestation": {"confirmed": True, "basis": "owned", "authorised_by": "t", "note": ""},
}
_VALIDATE = {"kind": "ip", "value": "172.28.0.10"}
_SCAN = {"target_id": "tgt_missing", "profile": "quick"}

# V0-V2 route matrix (expand per milestone).
ROUTES = [
    ("GET", "/api/v1/health", None, 200, False, None),
    ("GET", "/api/v1/auth/me", None, 401, False, None),
    ("GET", "/api/v1/auth/me", "viewer", 200, False, None),
    ("GET", "/api/v1/auth/me", "tester", 200, False, None),
    ("GET", "/api/v1/auth/me", "admin", 200, False, None),
    ("POST", "/api/v1/auth/logout", None, 403, False, None),  # CSRF missing
    ("POST", "/api/v1/auth/logout", "viewer", 200, True, None),
    ("GET", "/api/v1/targets", None, 401, False, None),
    ("GET", "/api/v1/targets", "viewer", 200, False, None),
    ("GET", "/api/v1/targets", "tester", 200, False, None),
    ("POST", "/api/v1/targets/validate", None, 403, False, None),  # CSRF missing
    ("POST", "/api/v1/targets/validate", "viewer", 403, True, _VALIDATE),
    ("POST", "/api/v1/targets/validate", "tester", 200, True, _VALIDATE),
    ("POST", "/api/v1/targets", "viewer", 403, True, _TARGET_PAYLOAD),
    ("POST", "/api/v1/targets", "tester", 403, True, _TARGET_PAYLOAD),
    ("GET", "/api/v1/scans", None, 401, False, None),
    ("GET", "/api/v1/scans", "viewer", 200, False, None),
    ("POST", "/api/v1/scans", "viewer", 403, True, _SCAN),
    ("POST", "/api/v1/scans", "tester", 404, True, _SCAN),  # authed+authorized, missing target
]
CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "vulnforge"}


@pytest.mark.asyncio
@pytest.mark.parametrize("method,path,role,expected,needs_csrf,body", ROUTES)
async def test_route_role_matrix(
    client: AsyncClient,
    fake_db,
    method: str,
    path: str,
    role: str | None,
    expected: int,
    needs_csrf: bool,
    body: dict | None,
) -> None:  # type: ignore[no-untyped-def]
    if role:
        fake_db.users.docs["admin"]["role"] = role
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "ChangeMeNow123!"},
            headers=CSRF,
        )
        assert login.status_code == 200
    headers = CSRF if needs_csrf else {}
    r = await client.request(method, path, headers=headers, json=body)
    assert r.status_code == expected, (method, path, role, r.status_code, r.text)
