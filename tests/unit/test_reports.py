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
async def test_compare_and_report_endpoints(client: AsyncClient, fake_db) -> None:  # type: ignore[no-untyped-def]
    await _login(client, fake_db, "admin")
    fake_db.scan_jobs.docs.extend(
        [
            {
                "scan_id": "s1",
                "target_id": "t1",
                "status": "completed",
                "profile": "quick",
                "coverage": {"nmap": "complete", "zap": "complete"},
                "stats": {"findings": 1},
            },
            {
                "scan_id": "s2",
                "target_id": "t1",
                "status": "completed",
                "profile": "quick",
                "coverage": {"nmap": "complete", "zap": "complete"},
                "stats": {"findings": 1},
            },
        ]
    )
    fake_db.scan_findings.docs.extend(
        [
            {
                "scan_id": "s1",
                "target_id": "t1",
                "fingerprint": "fp1",
                "kind": "web_alert",
                "title": "A",
                "severity": "low",
                "risk_score": 20,
                "state_at_scan": "suspected",
                "first_seen_scan": "s1",
            },
            {
                "scan_id": "s2",
                "target_id": "t1",
                "fingerprint": "fp1",
                "kind": "web_alert",
                "title": "A",
                "severity": "low",
                "risk_score": 20,
                "state_at_scan": "suspected",
                "first_seen_scan": "s1",
            },
        ]
    )
    fake_db.findings.docs.append(
        {
            "target_id": "t1",
            "fingerprint": "fp1",
            "title": "A",
            "severity": "low",
            "state": "suspected",
            "risk": {"score": 20, "band": "low"},
            "evidence": {"url": "http://172.28.0.10"},
        }
    )

    cmp = await client.get("/api/v1/scans/s2/compare?baseline=s1")
    assert cmp.status_code == 200
    assert cmp.json()["counts"]["unchanged"] == 1

    rep = await client.get("/api/v1/reports/scan/s2?baseline=s1")
    assert rep.status_code == 200
    body = rep.json()
    assert body["summary"]["scan_id"] == "s2"
    assert body["comparison"]["counts"]["unchanged"] == 1

    md = await client.get("/api/v1/reports/scan/s2?format=md")
    assert md.status_code == 200
    assert "VulnForge Scan Report" in md.text
