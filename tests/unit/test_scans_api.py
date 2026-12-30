from __future__ import annotations

import pytest
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:13000", "X-Requested-With": "vulnforge"}


async def _login(client: AsyncClient, fake_db, role: str) -> None:  # type: ignore[no-untyped-def]
    fake_db.users.docs["admin"]["role"] = role
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert r.status_code == 200


async def _create_target(client: AsyncClient) -> dict:
    payload = {
        "name": "juice",
        "kind": "ip",
        "value": "172.28.0.10",
        "tags": ["intentionally_vulnerable"],
        "criticality": "medium",
        "attestation": {
            "confirmed": True,
            "basis": "owned",
            "authorised_by": "tester",
            "note": "lab",
        },
    }
    r = await client.post("/api/v1/targets", json=payload, headers=CSRF)
    assert r.status_code == 200
    return r.json()


@pytest.mark.asyncio
async def test_create_scan_happy_path(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    target = await _create_target(client)
    r = await client.post(
        "/api/v1/scans", json={"target_id": target["target_id"], "profile": "quick"}, headers=CSRF
    )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "queued"
    assert body["target_snapshot"]["value"] == "172.28.0.10"
    assert any(e["action"] == "scan_create" for e in fake_db.audit_log.events)


@pytest.mark.asyncio
async def test_create_scan_rejects_scope_violation(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    target = await _create_target(client)
    # tamper stored target to an out-of-scope address
    fake_db.targets.docs[0]["value"] = "8.8.8.8"
    fake_db.targets.docs[0]["addresses"] = ["8.8.8.8"]
    r = await client.post(
        "/api/v1/scans", json={"target_id": target["target_id"], "profile": "quick"}, headers=CSRF
    )
    assert r.status_code == 400
    assert any(
        e["action"] == "scope_decision"
        and e["result"] == "deny"
        and e["details"]["stage"] == "scan_create"
        for e in fake_db.audit_log.events
    )


@pytest.mark.asyncio
async def test_scan_cancel_and_conflict(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    target = await _create_target(client)
    r = await client.post(
        "/api/v1/scans", json={"target_id": target["target_id"], "profile": "quick"}, headers=CSRF
    )
    scan_id = r.json()["scan_id"]
    # second scan conflicts (global lock)
    r2 = await client.post(
        "/api/v1/scans", json={"target_id": target["target_id"], "profile": "quick"}, headers=CSRF
    )
    assert r2.status_code == 409
    c = await client.post(f"/api/v1/scans/{scan_id}/cancel", headers=CSRF)
    assert c.status_code == 200
    assert c.json()["status"] == "cancelled"


@pytest.mark.asyncio
async def test_create_web_scan_requires_url_target(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    target = await _create_target(client)
    r = await client.post(
        "/api/v1/scans",
        json={"target_id": target["target_id"], "profile": "quick", "web": True},
        headers=CSRF,
    )
    assert r.status_code == 400
    assert "URL target" in r.json()["detail"]


@pytest.mark.asyncio
async def test_create_web_scan_on_url_target(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    r = await client.post(
        "/api/v1/targets",
        json={
            "name": "juice-web",
            "kind": "url",
            "value": "http://172.28.0.10:3000/",
            "tags": ["intentionally_vulnerable"],
            "criticality": "medium",
            "attestation": {
                "confirmed": True,
                "basis": "owned",
                "authorised_by": "tester",
                "note": "lab",
            },
        },
        headers=CSRF,
    )
    assert r.status_code == 200
    target = r.json()
    s = await client.post(
        "/api/v1/scans",
        json={"target_id": target["target_id"], "profile": "quick", "web": True},
        headers=CSRF,
    )
    assert s.status_code == 200
    assert s.json()["web"] is True
    assert s.json()["coverage"]["zap"] == "pending"


@pytest.mark.asyncio
async def test_create_active_web_scan_still_rejected(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    target = await _create_target(client)
    r = await client.post(
        "/api/v1/scans",
        json={
            "target_id": target["target_id"],
            "profile": "quick",
            "active_web": True,
            "confirm_name": "juice",
        },
        headers=CSRF,
    )
    assert r.status_code == 400
    assert "Active ZAP" in r.json()["detail"]
