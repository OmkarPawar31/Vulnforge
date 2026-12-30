from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from vulnforge.analysis.fingerprint import clean_text, redact

MAX_ALERTS = 500
MAX_EVIDENCE = 2000


class ZapError(RuntimeError):
    pass


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(url)
        if not parts.scheme or not parts.hostname:
            return None
        scheme = parts.scheme.lower()
        port = parts.port or (443 if scheme == "https" else 80)
        return (scheme, parts.hostname.lower(), int(port))
    except ValueError:
        return None


def context_include_regex(target_url: str) -> str:
    parts = urlsplit(target_url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    base = f"{scheme}://{host}:{port}/"
    return "^" + re.escape(base) + ".*"


def _is_ok(data: dict[str, Any]) -> bool:
    val = data.get("Result", data.get("result"))
    return str(val).upper() == "OK"


def _access_url_ok(data: dict[str, Any]) -> bool:
    if _is_ok(data):
        return True
    raw = data.get("accessUrl")
    if isinstance(raw, list):
        if not raw:
            return False
        for msg in raw:
            if not isinstance(msg, dict):
                return False
            header = str(msg.get("responseHeader") or "")
            first_line = header.splitlines()[0] if header else ""
            if not re.match(r"^HTTP/\S+\s+[23]\d\d\b", first_line):
                return False
        return True
    if isinstance(raw, str):
        if "responseHeader" not in raw:
            return raw.upper() == "OK"
        return bool(re.search(r"responseHeader['\"]?:\s*['\"]HTTP/\S+\s+[23]\d\d", raw))
    return False


def _sanitize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    refs_raw = alert.get("references", alert.get("reference", []))
    refs: list[str] = []
    if isinstance(refs_raw, list):
        refs = [clean_text(r, 400) for r in refs_raw[:5] if clean_text(r, 400)]
    elif isinstance(refs_raw, str) and refs_raw:
        refs = [clean_text(refs_raw, 400)]
    desc = redact(clean_text(alert.get("desc"), 1200), 1200)
    evidence_parts = [redact(alert.get("evidence"), MAX_EVIDENCE)]
    if alert.get("attack"):
        evidence_parts.append("param_attack: " + redact(alert.get("attack"), 300))
    return {
        "pluginId": clean_text(alert.get("pluginId"), 40),
        "alert": clean_text(alert.get("alert") or alert.get("name"), 200),
        "name": clean_text(alert.get("name") or alert.get("alert"), 200),
        "risk": clean_text(alert.get("risk"), 40),
        "riskcode": clean_text(alert.get("riskcode"), 10),
        "riskdesc": clean_text(alert.get("riskdesc"), 80),
        "confidence": clean_text(alert.get("confidence"), 20),
        "cweid": clean_text(alert.get("cweid"), 20),
        "url": clean_text(alert.get("url"), 500),
        "method": clean_text(alert.get("method"), 20),
        "param": clean_text(alert.get("param"), 200),
        "evidence": clean_text("\n".join(p for p in evidence_parts if p), MAX_EVIDENCE),
        "desc": desc,
        "solution": clean_text(alert.get("solution"), 1000),
        "references": refs,
    }


class ZapClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout_s: float = 30.0,
        *,
        spider_timeout_s: float = 300.0,
        pscan_timeout_s: float = 300.0,
        poll_interval_s: float = 2.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_s = timeout_s
        self.spider_timeout_s = spider_timeout_s
        self.pscan_timeout_s = pscan_timeout_s
        self.poll_interval_s = poll_interval_s

    def _params(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"apikey": self.api_key}
        if extra:
            params.update(extra)
        return params

    async def _get(
        self, client: Any, path: str, params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        r = await client.get(f"{self.base_url}{path}", params=self._params(params))
        r.raise_for_status()
        data = r.json()
        if not isinstance(data, dict):
            raise ZapError("unexpected ZAP response")
        return data

    async def _require_ok(
        self, client: Any, path: str, params: dict[str, Any], label: str
    ) -> dict[str, Any]:
        data = await self._get(client, path, params)
        if not _is_ok(data):
            raise ZapError(f"{label} failed: {str(data)[:200]}")
        return data

    async def version(self, client: Any) -> str | None:
        try:
            data = await self._get(client, "/JSON/core/view/version/")
            v = data.get("version")
            return str(v)[:120] if v else None
        except Exception:  # noqa: BLE001
            return None

    async def access_url(self, client: Any, url: str) -> None:
        data = await self._get(
            client,
            "/JSON/core/action/accessUrl/",
            {"url": url, "followRedirects": "false"},
        )
        if not _access_url_ok(data):
            raise ZapError(f"accessUrl failed: {str(data)[:200]}")

    async def spider(self, client: Any, url: str, context_name: str) -> str:
        data = await self._get(
            client,
            "/JSON/spider/action/scan/",
            {
                "url": url,
                "contextName": context_name,
                "recurse": "true",
                "subtreeOnly": "true",
            },
        )
        if "scan" not in data:
            raise ZapError("zap spider did not return scan id")
        return str(data["scan"])

    async def stop_spider(self, client: Any, scan_id: str) -> None:
        try:
            await self._get(client, "/JSON/spider/action/stopScan/", {"scanId": scan_id})
        except Exception:  # noqa: BLE001
            logging.getLogger(__name__).debug("spider stop failed", exc_info=True)

    async def spider_status(self, client: Any, scan_id: str) -> int:
        data = await self._get(client, "/JSON/spider/view/status/", {"scanId": scan_id})
        return int(str(data.get("status", "0")))

    async def pscan_records_to_scan(self, client: Any) -> int:
        data = await self._get(client, "/JSON/pscan/view/recordsToScan/")
        return int(str(data.get("recordsToScan", "0")))

    async def alerts(
        self, client: Any, baseurl: str, *, max_raw: int = 1500
    ) -> tuple[list[dict[str, Any]], bool]:
        start = 0
        count = 100
        out: list[dict[str, Any]] = []
        truncated = False
        while len(out) < max_raw:
            data = await self._get(
                client,
                "/JSON/core/view/alerts/",
                {"baseurl": baseurl, "start": str(start), "count": str(count)},
            )
            alerts = data.get("alerts", [])
            if not isinstance(alerts, list) or not alerts:
                break
            batch = [a for a in alerts if isinstance(a, dict)]
            out.extend(batch)
            if len(batch) < count:
                break
            start += count
        else:
            truncated = True
        return out[:max_raw], truncated

    async def _disable_autoupdate(self, client: Any) -> list[str]:
        warnings: list[str] = []
        for path in (
            "/JSON/autoupdate/action/setOptionCheckOnStart/",
            "/JSON/autoupdate/action/setOptionCheckAddonUpdates/",
        ):
            try:
                await self._get(client, path, {"Boolean": "false"})
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"{path.rsplit('/', 2)[-2]}:{exc.__class__.__name__}")
        return warnings

    async def passive_scan(
        self, target_url: str, *, cancel_event: asyncio.Event | None = None
    ) -> dict[str, Any]:
        def cancelled() -> bool:
            return bool(cancel_event and cancel_event.is_set())

        base_result: dict[str, Any] = {
            "tool": "zap",
            "mode": "passive",
            "version": None,
            "cancelled": False,
            "error": None,
            "alert_count": 0,
            "alerts": [],
            "alerts_truncated": False,
            "out_of_scope_alerts_ignored": 0,
            "spider_complete": False,
            "pscan_complete": False,
            "cleanup_warnings": [],
        }
        if cancelled():
            return {
                **base_result,
                "coverage": "partial",
                "cancelled": True,
                "error": "cancelled",
            }

        target_origin = _origin_tuple(target_url)
        context_name = (
            "vf_" + hashlib.sha256(f"{target_url}|{time.time()}".encode()).hexdigest()[:12]
        )
        context_created = False
        context_ready = False
        only_in_scope_set = False
        spider_scan_id: str | None = None
        spider_done = False
        pscan_done = False
        failed = False
        error: str | None = None
        raw_alerts: list[dict[str, Any]] = []
        raw_truncated = False
        version: str | None = None
        cleanup_warnings: list[str] = []
        timeout = httpx.Timeout(self.timeout_s)

        async with httpx.AsyncClient(timeout=timeout) as client:
            try:
                version = await self.version(client)
                cleanup_warnings.extend(await self._disable_autoupdate(client))
                ctx = await self._get(
                    client,
                    "/JSON/context/action/newContext/",
                    {"contextName": context_name},
                )
                if "contextId" not in ctx:
                    raise ZapError("newContext did not return contextId")
                context_created = True
                await self._require_ok(
                    client,
                    "/JSON/context/action/includeInContext/",
                    {
                        "contextName": context_name,
                        "regex": context_include_regex(target_url),
                    },
                    "includeInContext",
                )
                await self._require_ok(
                    client,
                    "/JSON/context/action/setContextInScope/",
                    {"contextName": context_name, "booleanInScope": "true"},
                    "setContextInScope",
                )
                context_ready = True
                await self._require_ok(
                    client,
                    "/JSON/pscan/action/setScanOnlyInScope/",
                    {"onlyInScope": "true"},
                    "setScanOnlyInScope",
                )
                only_in_scope_set = True
                for path, key, value in (
                    ("/JSON/spider/action/setOptionMaxDepth/", "Integer", "3"),
                    ("/JSON/spider/action/setOptionMaxDuration/", "Integer", "5"),
                ):
                    try:
                        await self._get(client, path, {key: value})
                    except Exception:  # noqa: BLE001
                        cleanup_warnings.append(path.rsplit("/", 2)[-2] + "_opt_failed")

                await self.access_url(client, target_url)
                spider_scan_id = await self.spider(client, target_url, context_name)
                spider_deadline = time.monotonic() + self.spider_timeout_s
                while True:
                    if cancelled():
                        break
                    status = await self.spider_status(client, spider_scan_id)
                    if status >= 100:
                        spider_done = True
                        break
                    if time.monotonic() >= spider_deadline:
                        error = "spider_timeout"
                        await self.stop_spider(client, spider_scan_id)
                        break
                    await asyncio.sleep(min(self.poll_interval_s, 1.0))

                pscan_deadline = time.monotonic() + self.pscan_timeout_s
                while not cancelled():
                    if await self.pscan_records_to_scan(client) <= 0:
                        pscan_done = True
                        break
                    if time.monotonic() >= pscan_deadline:
                        error = error or "pscan_timeout"
                        break
                    await asyncio.sleep(min(self.poll_interval_s, 1.0))

                raw_alerts, raw_truncated = await self.alerts(client, target_url)
            except Exception as exc:  # noqa: BLE001
                failed = True
                error = f"{exc.__class__.__name__}: {clean_text(str(exc), 200)}"
            finally:
                if spider_scan_id and not spider_done:
                    await self.stop_spider(client, spider_scan_id)
                if only_in_scope_set:
                    try:
                        await self._get(
                            client,
                            "/JSON/pscan/action/setScanOnlyInScope/",
                            {"onlyInScope": "false"},
                        )
                    except Exception:  # noqa: BLE001
                        cleanup_warnings.append("restore_pscan_scope_failed")
                if context_created:
                    try:
                        await self._get(
                            client,
                            "/JSON/context/action/removeContext/",
                            {"contextName": context_name},
                        )
                    except Exception:  # noqa: BLE001
                        cleanup_warnings.append("remove_context_failed")

        kept: list[dict[str, Any]] = []
        ignored = 0
        for alert in raw_alerts:
            url = str(alert.get("url") or "")
            if url and target_origin is not None:
                origin = _origin_tuple(url)
                if origin is None or origin != target_origin:
                    ignored += 1
                    continue
            kept.append(_sanitize_alert(alert))
        alerts_truncated = raw_truncated or len(kept) > MAX_ALERTS
        kept = kept[:MAX_ALERTS]

        is_cancelled = cancelled()
        if not context_ready:
            coverage = "failed"
        elif is_cancelled or failed or not (spider_done and pscan_done):
            coverage = "partial"
        else:
            coverage = "complete"
        if is_cancelled and not error:
            error = "cancelled"
        return {
            **base_result,
            "version": version,
            "coverage": coverage,
            "cancelled": is_cancelled,
            "error": error,
            "alert_count": len(kept),
            "alerts": kept,
            "alerts_truncated": alerts_truncated,
            "out_of_scope_alerts_ignored": ignored,
            "spider_complete": spider_done,
            "pscan_complete": pscan_done,
            "cleanup_warnings": cleanup_warnings[:20],
        }
