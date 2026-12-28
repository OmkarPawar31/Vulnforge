from __future__ import annotations

import asyncio
from typing import Any

import httpx


class ZapError(RuntimeError):
    pass


class ZapClient:
    def __init__(self, base_url: str, api_key: str, timeout_s: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_s = timeout_s

    def _params(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"apikey": self.api_key}
        if extra:
            params.update(extra)
        return params

    async def _get(
        self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        r = await client.get(f"{self.base_url}{path}", params=self._params(params))
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict):
            raise ZapError("unexpected ZAP response")
        return data

    async def version(self, client: httpx.AsyncClient) -> str | None:
        try:
            data = await self._get(client, "/JSON/core/view/version/")
            v = data.get("version")
            return str(v)[:120] if v else None
        except Exception:  # noqa: BLE001
            return None

    async def access_url(self, client: httpx.AsyncClient, url: str) -> None:
        await self._get(
            client, "/JSON/core/action/accessUrl/", {"url": url, "followRedirects": "true"}
        )

    async def spider(self, client: httpx.AsyncClient, url: str, *, max_children: int = 10) -> str:
        data = await self._get(
            client,
            "/JSON/spider/action/scan/",
            {
                "url": url,
                "maxChildren": str(max_children),
                "recurse": "true",
                "subtreeOnly": "true",
            },
        )
        if "scan" not in data:
            raise ZapError("zap spider did not return scan id")
        return str(data["scan"])

    async def spider_status(self, client: httpx.AsyncClient, scan_id: str) -> int:
        data = await self._get(client, "/JSON/spider/view/status/", {"scanId": scan_id})
        return int(str(data.get("status", "0")))

    async def pscan_records_to_scan(self, client: httpx.AsyncClient) -> int:
        data = await self._get(client, "/JSON/pscan/view/recordsToScan/")
        return int(str(data.get("recordsToScan", "0")))

    async def alerts(self, client: httpx.AsyncClient, baseurl: str) -> list[dict[str, Any]]:
        start = 0
        count = 100
        out: list[dict[str, Any]] = []
        while True:
            data = await self._get(
                client,
                "/JSON/core/view/alerts/",
                {"baseurl": baseurl, "start": str(start), "count": str(count)},
            )
            alerts = data.get("alerts", [])
            if not isinstance(alerts, list):
                break
            batch = [a for a in alerts if isinstance(a, dict)]
            out.extend(batch)
            if len(batch) < count or len(out) >= 500:
                break
            start += count
        return out[:500]

    async def passive_scan(
        self, target_url: str, *, cancel_event: asyncio.Event | None = None
    ) -> dict[str, Any]:
        def cancelled() -> bool:
            return bool(cancel_event and cancel_event.is_set())

        timeout = httpx.Timeout(self.timeout_s)
        async with httpx.AsyncClient(timeout=timeout) as client:
            try:
                version = await self.version(client)
                await self.access_url(client, target_url)
                scan_id = await self.spider(client, target_url)
                for _ in range(120):
                    if cancelled():
                        return {
                            "tool": "zap",
                            "mode": "passive",
                            "version": version,
                            "coverage": "partial",
                            "cancelled": True,
                            "error": "cancelled",
                            "alert_count": 0,
                            "alerts": [],
                        }
                    if await self.spider_status(client, scan_id) >= 100:
                        break
                    await asyncio.sleep(1)
                for _ in range(120):
                    if cancelled():
                        return {
                            "tool": "zap",
                            "mode": "passive",
                            "version": version,
                            "coverage": "partial",
                            "cancelled": True,
                            "error": "cancelled",
                            "alert_count": 0,
                            "alerts": [],
                        }
                    if await self.pscan_records_to_scan(client) <= 0:
                        break
                    await asyncio.sleep(1)
                alerts = await self.alerts(client, target_url)
                return {
                    "tool": "zap",
                    "mode": "passive",
                    "version": version,
                    "coverage": "partial" if cancelled() else "complete",
                    "cancelled": cancelled(),
                    "error": "cancelled" if cancelled() else None,
                    "alert_count": len(alerts),
                    "alerts": alerts,
                }
            except Exception as exc:  # noqa: BLE001
                return {
                    "tool": "zap",
                    "mode": "passive",
                    "coverage": "failed",
                    "cancelled": cancelled(),
                    "error": f"{exc.__class__.__name__}: {str(exc)[:200]}",
                    "alert_count": 0,
                    "alerts": [],
                }
