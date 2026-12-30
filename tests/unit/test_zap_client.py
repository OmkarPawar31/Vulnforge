from __future__ import annotations

import asyncio
from typing import Any

import pytest

from vulnforge.scanner.zap_client import ZapClient, context_include_regex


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


def _base_responses(alerts: list[dict[str, Any]] | None = None) -> dict[str, list[dict[str, Any]]]:
    return {
        "core/view/version/": [{"version": "2.16.0"}],
        "autoupdate/action/setOptionCheckOnStart/": [{"Result": "OK"}],
        "autoupdate/action/setOptionCheckAddonUpdates/": [{"Result": "OK"}],
        "context/action/newContext/": [{"contextId": "7"}],
        "context/action/includeInContext/": [{"Result": "OK"}],
        "context/action/setContextInScope/": [{"Result": "OK"}],
        "pscan/action/setScanOnlyInScope/": [{"Result": "OK"}],
        "spider/action/setOptionMaxDepth/": [{"Result": "OK"}],
        "spider/action/setOptionMaxDuration/": [{"Result": "OK"}],
        "core/action/accessUrl/": [{"Result": "OK"}],
        "spider/action/scan/": [{"scan": "1"}],
        "spider/view/status/": [{"status": "100"}],
        "pscan/view/recordsToScan/": [{"recordsToScan": "0"}],
        "core/view/alerts/": [{"alerts": list(alerts or [])}],
        "context/action/removeContext/": [{"Result": "OK"}],
        "spider/action/stopScan/": [{"Result": "OK"}],
    }


def test_context_include_regex_scopes_origin() -> None:
    rx = context_include_regex("http://172.28.0.10:3000/app")
    import re

    assert re.match(rx, "http://172.28.0.10:3000/")
    assert re.match(rx, "http://172.28.0.10:3000/api/users?x=1")
    assert not re.match(rx, "http://172.28.0.11:3000/")
    assert not re.match(rx, "http://172.28.0.10:8080/")
    assert not re.match(rx, "http://172X28X0X10:3000/")
    assert rx == "^" + re.escape("http://172.28.0.10:3000/") + ".*"

    plus_rx = context_include_regex("http://a+b.local/secret")
    assert re.match(plus_rx, "http://a+b.local:80/")
    assert not re.match(plus_rx, "http://aab.local:80/")


@pytest.mark.asyncio
async def test_zap_client_passive_scan_collects_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = _base_responses(
        [
            {
                "alert": "X-Content-Type-Options Header Missing",
                "riskcode": "1",
                "url": "http://172.28.0.10:3000/",
            },
            {"alert": "Out of origin", "riskcode": "3", "url": "http://172.28.0.11:3000/"},
        ]
    )
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)

    result = await ZapClient("http://zap:8080", "secret").passive_scan("http://172.28.0.10:3000/")
    assert result["coverage"] == "complete"
    assert result["alert_count"] == 1
    assert result["out_of_scope_alerts_ignored"] == 1
    assert result["version"] == "2.16.0"

    calls = {url.rsplit("/JSON/", 1)[-1]: params for url, params in fake.calls}
    assert "core/action/accessUrl/" in calls
    spider_calls = [p for u, p in fake.calls if u.endswith("/JSON/spider/action/scan/")]
    assert spider_calls and spider_calls[0]["contextName"].startswith("vf_")
    assert spider_calls[0]["subtreeOnly"] == "true"
    inc_calls = [p for u, p in fake.calls if u.endswith("/JSON/context/action/includeInContext/")]
    assert inc_calls and "172\\.28\\.0\\.10" in inc_calls[0]["regex"]
    in_scope_calls = [
        p for u, p in fake.calls if u.endswith("/JSON/pscan/action/setScanOnlyInScope/")
    ]
    assert in_scope_calls[0]["onlyInScope"] == "true"
    assert in_scope_calls[-1]["onlyInScope"] == "false"
    assert any(u.endswith("/JSON/context/action/removeContext/") for u, _ in fake.calls)


@pytest.mark.asyncio
async def test_zap_client_accepts_zap_216_access_url_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses = _base_responses(
        [{"alert": "Header", "riskcode": "1", "url": "http://172.28.0.10:3000/"}]
    )
    responses["core/action/accessUrl/"] = [
        {
            "accessUrl": [
                {
                    "note": "",
                    "rtt": "7",
                    "responseHeader": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n",
                    "responseBody": "<html></html>",
                }
            ]
        }
    ]
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)

    result = await ZapClient("http://172.28.0.3:8080", "secret").passive_scan(
        "http://172.28.0.10:3000/"
    )
    assert result["coverage"] == "complete"
    assert result["alert_count"] == 1
    assert result["error"] is None


@pytest.mark.asyncio
async def test_zap_client_refuses_spider_when_context_setup_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses = _base_responses()
    responses["context/action/includeInContext/"] = [{"code": "bad_view", "message": "no"}]
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)

    result = await ZapClient("http://zap:8080", "secret").passive_scan("http://172.28.0.10:3000/")
    assert result["coverage"] == "failed"
    assert not any(u.endswith("/JSON/spider/action/scan/") for u, _ in fake.calls)


@pytest.mark.asyncio
async def test_zap_client_passive_scan_respects_cancel(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = _base_responses()
    responses["spider/view/status/"] = [{"status": "0"}]
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)
    cancel = asyncio.Event()
    cancel.set()

    result = await ZapClient("http://zap:8080", "secret").passive_scan(
        "http://172.28.0.10:3000/", cancel_event=cancel
    )
    assert result["coverage"] == "partial"
    assert result["cancelled"] is True


@pytest.mark.asyncio
async def test_zap_client_spider_timeout_marks_partial_and_keeps_alerts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses = _base_responses(
        [{"alert": "Header", "riskcode": "1", "url": "http://172.28.0.10:3000/login"}]
    )
    responses["spider/view/status/"] = [{"status": "10"}]
    fake = _FakeAsyncClient(responses)
    monkeypatch.setattr("vulnforge.scanner.zap_client.httpx.AsyncClient", lambda timeout: fake)
    client = ZapClient("http://zap:8080", "secret")
    client.spider_timeout_s = 0.05
    client.poll_interval_s = 0.01

    result = await client.passive_scan("http://172.28.0.10:3000/")
    assert result["coverage"] == "partial"
    assert result["spider_complete"] is False
    assert result["pscan_complete"] is True
    assert result["alert_count"] == 1
    assert any(u.endswith("/JSON/spider/action/stopScan/") for u, _ in fake.calls)
    assert (
        result["cleanup_warnings"] == []
        or "remove_context_failed" not in result["cleanup_warnings"]
    )
