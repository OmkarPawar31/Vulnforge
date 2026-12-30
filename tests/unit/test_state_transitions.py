from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient

from tests.conftest import FakeDB
from tests.unit.test_auth import CSRF
from vulnforge.analysis.retest import can_resolve, profile_at_least

_CANDIDATE: dict[str, Any] = {
    "fingerprint": "web_w1",
    "kind": "web_alert",
    "source": "zap",
    "title": "X-Content-Type-Options missing",
    "severity": "medium",
    "cvss": None,
    "cve_id": None,
    "cwe": None,
    "kev": {"listed": False},
    "port": 80,
    "proto": "tcp",
    "address": "172.28.0.10",
    "url_path": "/",
    "method": "GET",
    "parameter": "",
    "plugin_id": "10021",
    "tool_confidence": "Medium",
    "evidence": "header missing",
    "remediation": "Add header",
    "references": [],
}


async def _login(client: AsyncClient, fake_db: FakeDB) -> None:
    fake_db.users.docs["admin"]["role"] = "admin"
    r = await client.post(
        "/api/v1/auth/login",
        json={"username": "admin", "password": "ChangeMeNow123!"},
        headers=CSRF,
    )
    assert r.status_code == 200


@pytest.mark.asyncio
async def test_manual_state_transitions_and_history(
    client: AsyncClient, fake_db: FakeDB
) -> None:
    await _login(client, fake_db)
    await fake_db.findings.insert_one(
        {
            "_id": "f1",
            "finding_id": "fnd_w1",
            "target_id": "tgt_1",
            "fingerprint": "web_w1",
            "kind": "web_alert",
            "severity": "medium",
            "state": "suspected",
            "state_history": [],
            "last_scan_id": "s1",
            "risk": {"score": 45.0, "band": "medium", "factors": []},
        }
    )
    bad = await client.patch(
        "/api/v1/findings/fnd_w1", json={"state": "validated"}, headers=CSRF
    )
    assert bad.status_code == 400
    assert "note" in bad.json()["detail"]

    ok = await client.patch(
        "/api/v1/findings/fnd_w1",
        json={"state": "validated", "note": "confirmed manually"},
        headers=CSRF,
    )
    assert ok.status_code == 200
    assert ok.json()["state"] == "validated"
    assert ok.json()["risk"]["score"] > 45.0

    back = await client.patch(
        "/api/v1/findings/fnd_w1", json={"state": "suspected"}, headers=CSRF
    )
    assert back.status_code == 200
    assert back.json()["state"] == "suspected"

    fp = await client.patch(
        "/api/v1/findings/fnd_w1",
        json={"state": "false_positive", "note": "benign"},
        headers=CSRF,
    )
    assert fp.status_code == 200
    assert fp.json()["risk"] == {
        "score": 0,
        "band": "none",
        "factors": [{"name": "state", "value": 0, "reason": "finding is false_positive"}],
    }

    rejected = await client.patch(
        "/api/v1/findings/fnd_w1", json={"state": "resolved"}, headers=CSRF
    )
    assert rejected.status_code == 400

    detail = await client.get("/api/v1/findings/fnd_w1", headers=CSRF)
    assert detail.status_code == 200
    history = detail.json()["state_history"]
    assert [h["state"] for h in history] == ["validated", "suspected", "false_positive"]
    assert history[0]["note"] == "confirmed manually"


@pytest.mark.asyncio
async def test_persist_findings_false_positive_and_regression(fake_db: FakeDB) -> None:
    from vulnforge.analysis.findings import persist_findings

    scan_s1 = {"scan_id": "s1", "target_id": "tgt_1", "profile": "standard"}
    scan_s2 = {"scan_id": "s2", "target_id": "tgt_1", "profile": "standard"}
    scan_s3 = {"scan_id": "s3", "target_id": "tgt_1", "profile": "standard"}

    summary1 = await persist_findings(fake_db, scan=scan_s1, findings=[_CANDIDATE])
    assert summary1["findings"] == 1
    assert summary1["resolved"] == 0
    doc = await fake_db.findings.find_one({"fingerprint": "web_w1"})
    assert doc is not None
    assert doc["state"] == "suspected"
    assert doc["state_history"][0]["note"] == "first_seen"

    await fake_db.findings.update_one(
        {"fingerprint": "web_w1"},
        {"$set": {"state": "false_positive", "risk": {"score": 0, "band": "none"}}},
    )
    await persist_findings(fake_db, scan=scan_s2, findings=[_CANDIDATE])
    doc = await fake_db.findings.find_one({"fingerprint": "web_w1"})
    assert doc is not None
    assert doc["state"] == "false_positive"
    assert doc["risk"]["score"] == 0

    await fake_db.findings.update_one(
        {"fingerprint": "web_w1"},
        {"$set": {"state": "resolved", "risk": {"score": None, "band": "none"}}},
    )
    await persist_findings(fake_db, scan=scan_s3, findings=[_CANDIDATE])
    doc = await fake_db.findings.find_one({"fingerprint": "web_w1"})
    assert doc is not None
    assert doc["state"] == "suspected"
    assert doc["state_history"][-1]["note"] == "regression"
    assert doc["risk"]["score"] > 0


def test_retest_can_resolve_coverage_rules() -> None:
    assert profile_at_least("standard", "quick") is True
    assert profile_at_least("quick", "standard") is False

    cve_finding = {"kind": "cve_match", "fingerprint": "cve_w1"}
    web_finding = {"kind": "web_alert", "fingerprint": "web_w1", "from_active_scan": False}
    full_scan = {
        "status": "completed",
        "cancel_requested": False,
        "profile": "standard",
        "coverage": {"nmap": "complete", "zap": "complete"},
        "nvd_status": "ok",
        "active_web": False,
    }
    assert can_resolve(cve_finding, full_scan, None) == (True, None)
    assert can_resolve(web_finding, full_scan, None) == (True, None)

    assert can_resolve(cve_finding, {**full_scan, "status": "cancelled"}, None)[0] is False
    assert can_resolve(
        cve_finding, {**full_scan, "coverage": {"nmap": "partial", "zap": "complete"}}, None
    )[1] == "nmap coverage is not complete"
    assert can_resolve(cve_finding, {**full_scan, "nvd_status": "unavailable"}, None)[1] == (
        "NVD status is unavailable; cannot confirm CVE absence"
    )
    assert can_resolve(
        web_finding, {**full_scan, "coverage": {"nmap": "complete", "zap": "partial"}}, None
    )[1] == "zap coverage is not complete"
    assert can_resolve(
        {**web_finding, "from_active_scan": True}, full_scan, None
    )[1] == "finding first seen by active scan requires an active rescan"
    assert can_resolve(
        cve_finding, full_scan, {"profile": "standard"}
    ) == (True, None)
    assert can_resolve(
        cve_finding, {**full_scan, "profile": "quick"}, {"profile": "standard"}
    )[1] == "comparison scan profile is less thorough than first-seen scan"
