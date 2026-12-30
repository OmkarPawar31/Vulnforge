from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:13000", "X-Requested-With": "vulnforge"}


@pytest.mark.asyncio
async def test_login_sets_httponly_cookie_and_me_works(client: AsyncClient) -> None:
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert r.status_code == 200
    cookie = r.headers.get("set-cookie", "")
    assert "vulnforge_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert "Path=/" in cookie
    assert "Max-Age=28800" in cookie
    assert "Secure" not in cookie

    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "admin"
    assert me.json()["role"] == "admin"


@pytest.mark.asyncio
async def test_login_failure_is_generic(client: AsyncClient) -> None:
    r = await client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "wrong"}, headers=CSRF
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid credentials"


@pytest.mark.asyncio
async def test_csrf_required_for_login_and_logout(client: AsyncClient) -> None:
    no_csrf = await client.post(
        "/api/v1/auth/login", json={"username": "admin", "password": "ChangeMeNow123!"}
    )
    assert no_csrf.status_code == 403
    # login properly then logout without csrf
    ok = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert ok.status_code == 200
    bad_logout = await client.post("/api/v1/auth/logout")
    assert bad_logout.status_code == 403
    good_logout = await client.post("/api/v1/auth/logout", headers=CSRF)
    assert good_logout.status_code == 200


@pytest.mark.asyncio
async def test_login_lockout_and_rate_limit(client: AsyncClient, fake_db: Any) -> None:
    for _ in range(5):
        r = await client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": "wrong"}, headers=CSRF
        )
        assert r.status_code == 401
        assert r.json()["detail"] == "Invalid credentials"
    user = await fake_db.users.find_one({"username": "admin"})
    assert user is not None
    locked_until = user.get("locked_until")
    assert locked_until is not None

    locked = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert locked.status_code == 401
    assert locked.json()["detail"] == "Invalid credentials"
    events = [dict(e) for e in fake_db.audit_log.events]
    assert any(e.get("result") == "locked" for e in events)

    for _ in range(14):
        r = await client.post(
            "/api/v1/auth/login", json={"username": "ghost", "password": "wrong"}, headers=CSRF
        )
        assert r.status_code == 401
    limited = await client.post(
        "/api/v1/auth/login", json={"username": "ghost", "password": "wrong"}, headers=CSRF
    )
    assert limited.status_code == 429
    assert limited.json()["detail"] == "Too many login attempts"
