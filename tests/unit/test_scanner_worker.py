from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from tests.conftest import FakeDB
from vulnforge.analysis.analyser import analyse_scan
from vulnforge.scanner.worker import _claim_job, _mark_worker_lost, process_job


class S:
    app_env = "test"
    scope_allowed_cidrs = "172.28.0.0/24"
    scope_deny_cidrs = "172.28.0.2/32,172.28.0.3/32"
    nvd_api_key = ""
    zap_api_key = "secret"
    zap_base_url = "http://zap:8080"


@pytest.mark.asyncio
async def test_claim_and_worker_lost() -> None:
    db = FakeDB()
    now = datetime.now(UTC)
    db.scan_jobs.docs.append(
        {
            "_id": "s1",
            "scan_id": "scan_old",
            "target_id": "t1",
            "status": "running",
            "created_at": now - timedelta(minutes=5),
            "lease": {"worker": "w1", "until": now - timedelta(seconds=5)},
            "cancel_requested": False,
        }
    )
    db.scan_jobs.docs.append(
        {
            "_id": "s2",
            "scan_id": "scan_new",
            "target_id": "t1",
            "status": "queued",
            "created_at": now,
            "lease": {"worker": None, "until": None},
            "cancel_requested": False,
            "profile": "quick",
        }
    )
    lost = await _mark_worker_lost(db)
    assert lost == 1
    assert db.scan_jobs.docs[0]["status"] == "failed"
    assert db.scan_jobs.docs[0]["error"] == "worker_lost"

    claimed = await _claim_job(db, "worker-1")
    assert claimed is not None
    assert claimed["scan_id"] == "scan_new"
    assert claimed["status"] == "running"
    assert claimed["lease"]["worker"] == "worker-1"


@pytest.mark.asyncio
async def test_scope_violation_marks_failed_and_audits(monkeypatch: pytest.MonkeyPatch) -> None:
    db = FakeDB()
    db.targets.docs.append(
        {
            "_id": "t1",
            "target_id": "t1",
            "name": "bad",
            "kind": "ip",
            "value": "8.8.8.8",
            "addresses": ["8.8.8.8"],
            "active": True,
        }
    )
    now = datetime.now(UTC)
    scan = {
        "_id": "s1",
        "scan_id": "scan_x",
        "target_id": "t1",
        "status": "running",
        "profile": "quick",
        "created_at": now,
        "cancel_requested": False,
        "lease": {"worker": "w1", "until": now + timedelta(seconds=60)},
    }
    db.scan_jobs.docs.append(scan)

    async def _no_nmap(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError("nmap must not run on out-of-scope target")

    monkeypatch.setattr("vulnforge.scanner.worker.scan_nmap", _no_nmap)
    await process_job(db, scan, S(), "worker-1")
    assert db.scan_jobs.docs[0]["status"] == "failed"
    assert db.scan_jobs.docs[0]["error"] == "scope_violation"
    assert any(
        e["action"] == "scope_decision"
        and e["result"] == "deny"
        and e["details"].get("stage") == "scanner"
        for e in db.audit_log.events
    )


@pytest.mark.asyncio
async def test_process_job_scans_then_analyser_completes(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _fake_kev(db):  # noqa: ANN001
        return "unavailable", {}

    monkeypatch.setattr("vulnforge.analysis.analyser.ensure_kev", _fake_kev)
    db = FakeDB()
    db.targets.docs.append(
        {
            "_id": "t1",
            "target_id": "t1",
            "name": "juice-web",
            "kind": "url",
            "value": "http://172.28.0.10:3000/",
            "addresses": ["172.28.0.10"],
            "active": True,
        }
    )
    now = datetime.now(UTC)
    scan = {
        "_id": "s1",
        "scan_id": "scan_web",
        "target_id": "t1",
        "status": "running",
        "profile": "quick",
        "web": True,
        "created_at": now,
        "cancel_requested": False,
        "target_snapshot": {"value": "http://172.28.0.10:3000/"},
        "lease": {"worker": "w1", "until": now + timedelta(seconds=60)},
    }
    db.scan_jobs.docs.append(scan)

    async def _fake_nmap(addresses, profile, cancel_event=None):  # noqa: ANN001, ANN002, ANN003
        return {
            "coverage": "complete",
            "cancelled": False,
            "nmap_version": "7.95",
            "hosts": [
                {
                    "address": "172.28.0.10",
                    "state": "up",
                    "ports": [
                        {"port": 3000, "proto": "tcp", "state": "open", "service": "http"},
                    ],
                }
            ],
        }

    class _FakeZap:
        def __init__(self, base_url: str, api_key: str) -> None:
            assert base_url == "http://zap:8080"
            assert api_key == "secret"

        async def passive_scan(self, target_url, cancel_event=None):  # noqa: ANN001, ANN003
            assert target_url == "http://172.28.0.10:3000/"
            return {
                "tool": "zap",
                "mode": "passive",
                "version": "2.16.0",
                "coverage": "complete",
                "cancelled": False,
                "error": None,
                "alert_count": 1,
                "alerts": [
                    {
                        "alert": "Missing Header",
                        "riskcode": "1",
                        "pluginId": "90021",
                        "url": "http://172.28.0.10:3000/",
                    }
                ],
            }

    monkeypatch.setattr("vulnforge.scanner.worker.scan_nmap", _fake_nmap)
    monkeypatch.setattr("vulnforge.scanner.worker.ZapClient", _FakeZap)
    await process_job(db, scan, S(), "worker-1")

    job = db.scan_jobs.docs[0]
    assert job["status"] == "scanned"
    assert job["coverage"] == {"nmap": "complete", "zap": "complete"}
    assert job["stats"]["zap_alerts"] == 1
    assert len(db.scan_results.docs) == 2

    # analyser pass (separate worker in API lifespan)
    stats = await analyse_scan(db, job, S())
    job = db.scan_jobs.docs[0]
    assert job["status"] == "completed"
    assert stats["findings"] >= 1
    assert len(db.findings.docs) >= 1
    assert len(db.scan_findings.docs) >= 1
