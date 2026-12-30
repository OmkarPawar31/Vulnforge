from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests.conftest import FakeDB
from vulnforge.analysis import kev
from vulnforge.analysis.findings import build_cve_candidates
from vulnforge.config import Settings

_CPE23 = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def _feed_payload() -> dict[str, Any]:
    return {
        "catalogVersion": "2026.01.01",
        "dateReleased": "2026-01-01",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-41773",
                "vendorProject": "Apache",
                "product": "HTTP Server",
                "vulnerabilityName": "Apache HTTP Server Path Traversal",
                "dateAdded": "2021-11-03",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2021-11-17",
            },
            {"cveID": "INVALID"},
        ],
    }


@pytest.mark.asyncio
async def test_refresh_kev_and_freshness(monkeypatch: pytest.MonkeyPatch, fake_db: FakeDB) -> None:
    class _Response:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, Any]:
            return _feed_payload()

    class _Client:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _Client:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str) -> _Response:
            return _Response()

    monkeypatch.setattr(kev.httpx, "AsyncClient", _Client)
    status, meta = await kev.refresh_kev(fake_db)
    assert status == "ok"
    assert kev.is_fresh(meta)
    assert meta["count"] == 1
    doc = await kev.kev_lookup(fake_db, "CVE-2021-41773")
    assert doc is not None
    assert doc["required_action"] == "Apply updates per vendor instructions."
    index = await kev.kev_index(fake_db)
    assert "CVE-2021-41773" in index
    status2, _ = await kev.ensure_kev(fake_db)
    assert status2 == "ok"


@pytest.mark.asyncio
async def test_kev_join_in_cve_candidates(fake_db: FakeDB) -> None:
    await fake_db.kev.insert_one(
        {
            "_id": "k1",
            "cve_id": "CVE-2021-41773",
            "date_added": "2021-11-03",
            "required_action": "Apply updates per vendor instructions.",
        }
    )
    await fake_db.kev.insert_one({"_id": "meta", "status": "ok", "fetched_at": datetime.now(UTC)})
    await fake_db.nvd_cache.insert_one(
        {
            "cpe": _CPE23,
            "status": "ok",
            "fetched_at": datetime.now(UTC),
            "expires_at": datetime.now(UTC) + timedelta(days=7),
            "cves": [
                {
                    "id": "CVE-2021-41773",
                    "cve_id": "CVE-2021-41773",
                    "cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N", "version": "3.1"},
                    "description": "Path traversal",
                    "references": [],
                },
                {
                    "id": "CVE-2021-42013",
                    "cve_id": "CVE-2021-42013",
                    "cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N", "version": "3.1"},
                    "description": "Path traversal follow-up",
                    "references": [],
                },
            ],
        }
    )
    nmap_result = {
        "hosts": [
            {
                "address": "172.28.0.10",
                "state": "up",
                "ports": [
                    {
                        "port": 80,
                        "proto": "tcp",
                        "state": "open",
                        "service": "http",
                        "product": "Apache httpd",
                        "version": "2.4.49",
                        "cpe": ["cpe:/a:apache:http_server:2.4.49"],
                        "banner": "Apache httpd 2.4.49",
                    }
                ],
            }
        ]
    }
    candidates, unassessed, detail = await build_cve_candidates(
        fake_db, "tgt_1", nmap_result, Settings()
    )
    assert unassessed == []
    assert detail["kev_status"] == "ok"
    assert len(candidates) == 2
    kev_map = {c["cve_id"]: c for c in candidates}
    assert kev_map["CVE-2021-41773"]["kev"]["listed"] is True
    assert "CISA KEV: Apply updates" in kev_map["CVE-2021-41773"]["remediation"]
    assert kev_map["CVE-2021-42013"]["kev"]["listed"] is False
    assert "CISA KEV" not in kev_map["CVE-2021-42013"]["remediation"]
