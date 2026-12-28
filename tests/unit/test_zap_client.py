from __future__ import annotations

import asyncio
from typing import Any

import pytest

from vulnforge.scanner.zap_client import ZapClient


class _FakeResponse:
    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._data


class _FakeAsyncClient:
    def __init__(self, responses: dict[str, list[dict[str, Any]]]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def __aenter__(self) -> _FakeAsyncClient:
        return self

    async def __aexit__(self, *args: Any) -> None:
        return None

    async def get(self, url: str, params: dict[str, Any] | None = None) -> _FakeResponse:
        self.calls.append((url, params or {}))
        path = url.split("/JSON/", 1)[-1]
        seq = self.responses.get(path, [{}])
        data = seq.pop(0) if len(seq) > 1 else seq[0]
        return _FakeResponse(data)


@pytest.mark.asyncio
async def test_zap_client_passive_scan_collects_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = {
        "core/view/version/": [{"version": "2.16.0"}],
        "core/action/accessUrl/": [{"result": "OK"}],
        "spider/action/scan/": [{"scan": "1"}],
        "spider/view/status/": [{"status": "100"}],
        "pscan/view/recordsToScan/": [{"recordsToScan": "0"}],
        "core/view/alerts/": [
            {
                "alerts": [
                    {"alert": "X-Content-Type-Options Header Missing", "riskcode": "1"},
                ]
            }
        ],
    }
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)

    result = await ZapClient("http://zap:8080", "secret").passive_scan("http://172.28.0.10:3000/")
    assert result["coverage"] == "complete"
    assert result["alert_count"] == 1
    assert result["version"] == "2.16.0"
    assert any(url.endswith("/JSON/core/action/accessUrl/") for url, _ in fake.calls)
    assert any(url.endswith("/JSON/spider/action/scan/") for url, _ in fake.calls)


@pytest.mark.asyncio
async def test_zap_client_passive_scan_respects_cancel(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = {
        "core/view/version/": [{"version": "2.16.0"}],
        "core/action/accessUrl/": [{"result": "OK"}],
        "spider/action/scan/": [{"scan": "1"}],
        "spider/view/status/": [{"status": "0"}],
    }
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)
    cancel = asyncio.Event()
    cancel.set()

    result = await ZapClient("http://zap:8080", "secret").passive_scan(
        "http://172.28.0.10:3000/", cancel_event=cancel
    )
    assert result["coverage"] == "partial"
    assert result["cancelled"] is True
    assert result["alert_count"] == 0
