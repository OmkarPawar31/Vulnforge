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


@pytest.mark.asyncio
async def test_target_validate_preview_is_audited(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "tester")
    ok = await client.post(
        "/api/v1/targets/validate", json={"kind": "ip", "value": "172.28.0.10"}, headers=CSRF
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["allowed"] is True
    assert body["normalised"] == "172.28.0.10"

    bad = await client.post(
        "/api/v1/targets/validate", json={"kind": "ip", "value": "8.8.8.8"}, headers=CSRF
    )
    assert bad.status_code == 200
    assert bad.json()["allowed"] is False
    actions = [e["action"] for e in fake_db.audit_log.events]
    assert actions.count("scope_decision") >= 2


@pytest.mark.asyncio
async def test_admin_can_register_target_and_out_of_scope_rejected(
    client: AsyncClient, fake_db
) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    payload = {
        "name": "juice",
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
    }
    r = await client.post("/api/v1/targets", json=payload, headers=CSRF)
    assert r.status_code == 200
    body = r.json()
    assert body["value"] == "http://172.28.0.10:3000/"
    assert body["addresses"] == ["172.28.0.10"]

    bad = dict(payload)
    bad["name"] = "public"
    bad["value"] = "http://8.8.8.8/"
    r2 = await client.post("/api/v1/targets", json=bad, headers=CSRF)
    assert r2.status_code == 400
    assert any(
        e["action"] == "scope_decision" and e["result"] == "deny" for e in fake_db.audit_log.events
    )


@pytest.mark.asyncio
async def test_viewer_cannot_create_target(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "viewer")
    payload = {
        "name": "juice",
        "kind": "ip",
        "value": "172.28.0.10",
        "attestation": {
            "confirmed": True,
            "basis": "owned",
            "authorised_by": "tester",
            "note": "lab",
        },
    }
    r = await client.post("/api/v1/targets", json=payload, headers=CSRF)
    assert r.status_code == 403
