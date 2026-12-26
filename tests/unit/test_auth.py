from __future__ import annotations

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:3000", "X-Requested-With": "vulnforge"}


@pytest.mark.asyncio
async def test_login_sets_httponly_cookie_and_me_works(client: AsyncClient) -> None:
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert r.status_code == 200
    assert "vulnforge_session=" in r.headers.get("set-cookie", "")
    assert "HttpOnly" in r.headers.get("set-cookie", "")
    assert "SameSite=strict" in r.headers.get("set-cookie", "")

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
