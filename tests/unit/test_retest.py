from __future__ import annotations

import pytest

from tests.conftest import FakeDB
from vulnforge.analysis.retest import compare_scans


@pytest.mark.asyncio
async def test_compare_scans_reports_new_resolved_and_not_comparable() -> None:
    db = FakeDB()
    db.scan_jobs.docs.extend(
        [
            {
                "scan_id": "s1",
                "target_id": "t1",
                "status": "completed",
                "profile": "quick",
                "coverage": {"nmap": "complete", "zap": "complete"},
            },
            {
                "scan_id": "s2",
                "target_id": "t1",
                "status": "completed",
                "profile": "quick",
                "coverage": {"nmap": "partial", "zap": "complete"},
            },
        ]
    )
    db.scan_findings.docs.extend(
        [
            {
                "scan_id": "s1",
                "target_id": "t1",
                "fingerprint": "fp_same",
                "kind": "web_alert",
                "title": "A",
                "severity": "low",
                "risk_score": 20,
                "first_seen_scan": "s1",
            },
            {
                "scan_id": "s1",
                "target_id": "t1",
                "fingerprint": "fp_gone",
                "kind": "cve_match",
                "title": "B",
                "severity": "high",
                "risk_score": 70,
                "first_seen_scan": "s1",
            },
            {
                "scan_id": "s2",
                "target_id": "t1",
                "fingerprint": "fp_same",
                "kind": "web_alert",
                "title": "A",
                "severity": "low",
                "risk_score": 20,
                "first_seen_scan": "s1",
            },
            {
                "scan_id": "s2",
                "target_id": "t1",
                "fingerprint": "fp_new",
                "kind": "web_alert",
                "title": "C",
                "severity": "medium",
                "risk_score": 45,
                "first_seen_scan": "s2",
            },
        ]
    )

    out = await compare_scans(db, "s1", "s2")
    assert out["counts"]["new"] == 1
    assert out["counts"]["unchanged"] == 1
    # cve match cannot be resolved when nmap coverage is partial
    assert out["counts"]["not_comparable"] == 1
    assert out["counts"]["resolved"] == 0
