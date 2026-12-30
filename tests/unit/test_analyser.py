from __future__ import annotations

import pytest

from tests.conftest import FakeDB
from vulnforge.analysis.analyser import analyse_scan


class S:
    app_env = "test"
    nvd_api_key = ""
    scope_allowed_cidrs = "172.28.0.0/24"
    scope_deny_cidrs = "172.28.0.2/32,172.28.0.3/32"


@pytest.mark.asyncio
async def test_analyser_marks_scan_completed_and_writes_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _fake_kev(db):  # noqa: ANN001
        return "unavailable", {}

    monkeypatch.setattr("vulnforge.analysis.analyser.ensure_kev", _fake_kev)
    db = FakeDB()
    db.targets.docs.append(
        {
            "target_id": "t1",
            "name": "juice",
            "kind": "ip",
            "value": "172.28.0.10",
            "criticality": "medium",
            "active": True,
        }
    )
    scan = {
        "_id": "s1",
        "scan_id": "scan_a",
        "target_id": "t1",
        "status": "scanned",
        "profile": "quick",
        "active_web": False,
        "coverage": {"nmap": "complete", "zap": "skipped"},
        "stats": {},
    }
    db.scan_jobs.docs.append(scan)
    db.scan_results.docs.append(
        {
            "scan_id": "scan_a",
            "kind": "nmap",
            "idx": 0,
            "payload": {
                "coverage": "complete",
                "hosts": [
                    {
                        "address": "172.28.0.10",
                        "state": "up",
                        "ports": [
                            {"port": 3000, "proto": "tcp", "state": "open", "service": "http"}
                        ],
                    }
                ],
            },
        }
    )

    # no CVE/NVD match without CPE; analyser should still complete
    stats = await analyse_scan(db, scan, S())
    job = db.scan_jobs.docs[0]
    assert job["status"] == "completed"
    assert stats["findings"] == 0
    assert "not_comparable" in stats
