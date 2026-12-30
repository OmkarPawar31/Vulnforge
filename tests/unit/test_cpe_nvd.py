from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests.conftest import FakeDB
from vulnforge.analysis import nvd
from vulnforge.config import Settings

_CPE23 = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"


def test_cpe22_to_23_conversion() -> None:
    assert nvd.cpe22_to_23("cpe:/a:apache:http_server:2.4.49") == _CPE23
    assert nvd.cpe22_to_23(_CPE23) == _CPE23
    assert nvd.cpe22_to_23("cpe:/a:apache:http_server:2.4.49:") == _CPE23
    assert nvd.cpe22_to_23("cpe:/a:apache") == "cpe:2.3:a:apache:*:*:*:*:*:*:*:*:*"
    assert nvd.cpe22_to_23("not-a-cpe") is None
    assert nvd.cpe22_to_23("cpe:2.3:a:apache:http_server") is None


def test_parse_cves_extracts_golden_fields() -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-41773",
                    "descriptions": [{"lang": "en", "value": "Path traversal"}],
                    "published": "2021-10-05T00:00:00.000",
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"}}
                        ]
                    },
                    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-22"}]}],
                    "references": [{"url": "https://example.invalid/advisory"}],
                }
            },
            {"cve": {"id": "INVALID"}},
        ]
    }
    out = nvd.parse_cves(payload)
    assert len(out) == 1
    cve = out[0]
    assert cve["id"] == "CVE-2021-41773"
    assert cve["cve_id"] == "CVE-2021-41773"
    assert cve["cvss"] == {"score": 9.8, "vector": "CVSS:3.1/AV:N", "version": "3.1"}
    assert cve["description"] == "Path traversal"
    assert cve["cwe"] == "CWE-22"
    assert cve["references"] == ["https://example.invalid/advisory"]


@pytest.mark.asyncio
async def test_cached_cves_positive_and_negative_ttl(
    monkeypatch: pytest.MonkeyPatch, fake_db: FakeDB
) -> None:
    async def _noop_sleep(_delay_s: float) -> None:
        return None

    monkeypatch.setattr(nvd, "_throttled_sleep", _noop_sleep)
    nvd._reset_nvd_throttle()
    calls: list[int] = []

    class _Response:
        def __init__(self, payload: dict[str, Any], status_ok: bool = True) -> None:
            self._payload = payload
            self._ok = status_ok

        def raise_for_status(self) -> None:
            if not self._ok:
                raise nvd.httpx.HTTPError("boom")

        def json(self) -> dict[str, Any]:
            return self._payload

    class _Client:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> _Client:
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def get(self, url: str, params: dict[str, Any], headers: dict[str, str]) -> _Response:
            calls.append(1)
            if len(calls) == 1:
                return _Response(
                    {
                        "totalResults": 1,
                        "vulnerabilities": [
                            {"cve": {"id": "CVE-2021-41773", "metrics": {}}}
                        ],
                    }
                )
            return _Response({}, status_ok=False)

    monkeypatch.setattr(nvd.httpx, "AsyncClient", _Client)
    settings = Settings()
    cves, status, _ = await nvd.cached_cves(fake_db, _CPE23, settings)
    assert status == "ok"
    assert [c["cve_id"] for c in cves] == ["CVE-2021-41773"]
    assert len(calls) == 1

    cached = await fake_db.nvd_cache.find_one({"cpe": _CPE23})
    assert cached is not None
    assert cached["status"] == "ok"
    expiry = cached["expires_at"]
    assert isinstance(expiry, datetime)
    assert expiry - datetime.now(UTC) > timedelta(days=6)

    cves2, status2, _ = await nvd.cached_cves(fake_db, _CPE23, settings)
    assert status2 == "ok"
    assert len(cves2) == 1
    assert len(calls) == 1

    await fake_db.nvd_cache.update_one(
        {"cpe": _CPE23}, {"$set": {"expires_at": datetime.now(UTC) - timedelta(seconds=1)}}
    )
    cves3, status3, _ = await nvd.cached_cves(fake_db, _CPE23, settings)
    assert cves3 == []
    assert status3 == "unavailable"
    assert len(calls) == 2
    failed = await fake_db.nvd_cache.find_one({"cpe": _CPE23})
    assert failed is not None
    assert failed["status"] == "ok"
    assert failed["last_error_at"] is not None

    neg_cpe = "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*"
    neg_cves, neg_status, _ = await nvd.cached_cves(fake_db, neg_cpe, settings)
    assert neg_cves == []
    assert neg_status == "unavailable"
    assert len(calls) == 3
    neg_doc = await fake_db.nvd_cache.find_one({"cpe": neg_cpe})
    assert neg_doc is not None
    assert neg_doc["status"] == "unavailable"
    neg_expiry = neg_doc["expires_at"]
    assert isinstance(neg_expiry, datetime)
    assert neg_expiry - datetime.now(UTC) < timedelta(minutes=16)

    neg_cves2, neg_status2, _ = await nvd.cached_cves(fake_db, neg_cpe, settings)
    assert neg_cves2 == []
    assert neg_status2 == "unavailable"
    assert len(calls) == 3
