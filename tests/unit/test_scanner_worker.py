from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from vulnforge.scanner.worker import _claim_job, _mark_worker_lost, process_job

from tests.conftest import FakeDB


class S:
    app_env = "test"
    scope_allowed_cidrs = "172.28.0.0/24"
    scope_deny_cidrs = "172.28.0.2/32,172.28.0.3/32"


@pytest.mark.asyncio
async def test_claim_and_worker_lost() -> None:
    db = FakeDB()
    now = datetime.now(UTC)
    db.scan_jobs.docs.append({
        "_id": "s1", "scan_id": "scan_old", "target_id": "t1", "status": "running",
        "created_at": now - timedelta(minutes=5),
        "lease": {"worker": "w1", "until": now - timedelta(seconds=5)},
        "cancel_requested": False,
    })
    db.scan_jobs.docs.append({
        "_id": "s2", "scan_id": "scan_new", "target_id": "t1", "status": "queued",
        "created_at": now, "lease": {"worker": None, "until": None}, "cancel_requested": False,
        "profile": "quick",
    })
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
    db.targets.docs.append({
        "_id": "t1", "target_id": "t1", "name": "bad", "kind": "ip", "value": "8.8.8.8",
        "addresses": ["8.8.8.8"], "active": True,
    })
    now = datetime.now(UTC)
    scan = {
        "_id": "s1", "scan_id": "scan_x", "target_id": "t1", "status": "running",
        "profile": "quick", "created_at": now, "cancel_requested": False,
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
