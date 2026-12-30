from __future__ import annotations

import pytest

from tests.conftest import FakeDB
from vulnforge.analysis.findings import build_web_candidates, merge_findings, persist_findings


@pytest.mark.asyncio
async def test_web_findings_persist_and_resolve() -> None:
    db = FakeDB()
    db.targets.docs.append(
        {
            "target_id": "t1",
            "name": "web",
            "kind": "url",
            "value": "http://172.28.0.10:3000/",
            "criticality": "medium",
            "active": True,
        }
    )
    scan = {
        "scan_id": "scan_1",
        "target_id": "t1",
        "profile": "quick",
        "active_web": False,
        "coverage": {"nmap": "skipped", "zap": "complete"},
        "status": "scanned",
    }
    db.scan_jobs.docs.append(dict(scan))

    zap = {
        "alerts": [
            {
                "alert": "X-Frame-Options Missing",
                "riskcode": "2",
                "pluginId": "90022",
                "url": "http://172.28.0.10/",
                "confidence": "Medium",
            },
            {
                "alert": "Info Leak",
                "riskcode": "1",
                "pluginId": "100",
                "url": "http://172.28.0.10:3000/",
                "confidence": "High",
            },
        ]
    }
    findings = merge_findings(build_web_candidates(zap, "t1"))
    assert len(findings) == 2
    summary = await persist_findings(db, scan=scan, findings=findings, criticality="medium")
    assert summary["findings"] == 2
    assert len(db.findings.docs) == 2
    assert len(db.scan_findings.docs) == 2

    # second scan sees only one alert -> other resolves
    scan2 = {
        "scan_id": "scan_2",
        "target_id": "t1",
        "profile": "quick",
        "active_web": False,
        "coverage": {"nmap": "skipped", "zap": "complete"},
        "status": "completed",
    }
    db.scan_jobs.docs.append(dict(scan2))
    findings2 = merge_findings(build_web_candidates({"alerts": [zap["alerts"][1]]}, "t1"))
    summary2 = await persist_findings(db, scan=scan2, findings=findings2, criticality="medium")
    assert summary2["resolved"] == 1
    states = {d["title"]: d["state"] for d in db.findings.docs}
    assert "resolved" in states.values()
