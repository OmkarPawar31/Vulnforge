from __future__ import annotations

import asyncio
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import httpx

from vulnforge.analysis.fingerprint import clean_text
from vulnforge.config import Settings

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_DAYS = 7
_CPE22 = re.compile(r"^cpe:/([a-z]):(.+)$")
_UNESCAPE_KEEP_COLON = re.compile(r"\\([^:\\])")
_CVSS_VERSIONS = (
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
)

_THROTTLE_LOCK = asyncio.Lock()


_LAST_REQUEST_MONO: float = 0.0


def _reset_nvd_throttle() -> None:
    global _LAST_REQUEST_MONO
    _LAST_REQUEST_MONO = 0.0


def cpe22_to_23(cpe: object) -> str | None:
    raw = clean_text(cpe, 300)
    if raw.startswith("cpe:2.3:"):
        parts = raw.split(":")
        return raw if len(parts) == 13 and parts[2] in {"a", "o", "h", "*"} else None
    m = _CPE22.match(raw)
    if not m:
        return None
    part, rest = m.group(1), m.group(2)
    if part not in {"a", "o", "h", "*"}:
        return None
    chunks = re.split(r"(?<!\\):", rest)
    fields = [_UNESCAPE_KEEP_COLON.sub(r"\1", f) for f in chunks[:10]]
    while len(fields) < 10:
        fields.append("*")
    fields = [f if f else "*" for f in fields]
    return "cpe:2.3:" + ":".join([part, *fields])


def _cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    for key, label in _CVSS_VERSIONS:
        items = metrics.get(key)
        if isinstance(items, list) and items and isinstance(items[0], dict):
            data = items[0].get("cvssData") or {}
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            try:
                return float(str(score)), str(data.get("vectorString") or ""), label
            except (TypeError, ValueError):
                return None, None, label
    return None, None, None


def parse_cves(payload: dict[str, Any], max_desc: int = 300) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    vulns = payload.get("vulnerabilities") or []
    if not isinstance(vulns, list):
        return out
    for item in vulns:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve") or {}
        if not isinstance(cve, dict):
            continue
        cid = clean_text(cve.get("id"), 40)
        if not cid.startswith("CVE-"):
            continue
        descriptions = [d for d in (cve.get("descriptions") or []) if isinstance(d, dict)]
        desc = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
        if not desc and descriptions:
            desc = descriptions[0].get("value")
        metrics = cast("dict[str, Any]", cve.get("metrics") or {})
        score, vector, metric_version = _cvss(metrics)
        cwe = None
        for w in cve.get("weaknesses") or []:
            if not isinstance(w, dict):
                continue
            for d in w.get("description") or []:
                if not isinstance(d, dict):
                    continue
                val = clean_text(d.get("value"), 40)
                if val.startswith("CWE-"):
                    cwe = val
                    break
            if cwe:
                break
        refs = [
            clean_text(r.get("url"), 500)
            for r in (cve.get("references") or [])[:5]
            if isinstance(r, dict) and clean_text(r.get("url"), 500)
        ]
        out.append(
            {
                "id": cid,
                "cve_id": cid,
                "cvss": {"score": score, "vector": vector, "version": metric_version},
                "description": clean_text(desc, max_desc),
                "published": clean_text(cve.get("published"), 40),
                "cwe": cwe,
                "references": refs,
            }
        )
    return out


async def _throttled_sleep(delay_s: float) -> None:
    global _LAST_REQUEST_MONO
    async with _THROTTLE_LOCK:
        now = time.monotonic()
        wait_s = delay_s - (now - _LAST_REQUEST_MONO)
        if wait_s > 0:
            await asyncio.sleep(wait_s)
        _LAST_REQUEST_MONO = time.monotonic()


class NvdClient:
    def __init__(self, settings: Settings) -> None:
        self.api_key = clean_text(getattr(settings, "nvd_api_key", ""), 200)
        self.delay = 0.7 if self.api_key else 6.2
        self.timeout = 30.0
        self.base_url = clean_text(getattr(settings, "nvd_base_url", ""), 300) or NVD_BASE

    async def fetch_cpe(self, cpe23: str, max_pages: int = 5) -> tuple[list[dict[str, Any]], str]:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        results: list[dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                for page in range(max_pages):
                    params: dict[str, Any] = {
                        "cpeName": cpe23,
                        "resultsPerPage": 2000,
                        "startIndex": page * 2000,
                    }
                    await _throttled_sleep(self.delay)
                    r = await client.get(self.base_url, params=params, headers=headers)
                    r.raise_for_status()
                    body = r.json()
                    if not isinstance(body, dict):
                        return [], "unavailable"
                    results.extend(parse_cves(body))
                    total = int(body.get("totalResults") or 0)
                    if len(results) >= total or not body.get("vulnerabilities"):
                        break
            deduped = {str(c["cve_id"]): c for c in results if c.get("cve_id")}
            return list(deduped.values()), "ok"
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return [], "unavailable"


async def cached_cves(
    db: Any, cpe23: str, settings: Settings
) -> tuple[list[dict[str, Any]], str, datetime | None]:
    cached = await db.nvd_cache.find_one({"cpe": cpe23})
    now = datetime.now(UTC)
    expires = (cached or {}).get("expires_at")
    if isinstance(expires, datetime) and expires.tzinfo is None:
        expires = expires.replace(tzinfo=UTC)
    if cached and isinstance(expires, datetime) and expires > now:
        if cached.get("status") == "ok":
            return (
                list(cached.get("cves", [])),
                "ok",
                cached.get("fetched_at"),
            )
        if cached.get("status") == "unavailable":
            return [], "unavailable", cached.get("fetched_at")
    client = NvdClient(settings)
    cves, status = await client.fetch_cpe(cpe23)
    fetched_at = now if status == "ok" else (cached or {}).get("fetched_at")
    if status == "ok":
        await db.nvd_cache.update_one(
            {"cpe": cpe23},
            {
                "$set": {
                    "cpe": cpe23,
                    "cves": cves,
                    "status": "ok",
                    "fetched_at": fetched_at,
                    "expires_at": now + timedelta(days=CACHE_TTL_DAYS),
                    "last_error_at": None,
                }
            },
            upsert=True,
        )
        return cves, "ok", fetched_at
    negative_expiry = now + timedelta(minutes=15)
    if cached and cached.get("status") == "ok":
        await db.nvd_cache.update_one({"cpe": cpe23}, {"$set": {"last_error_at": now}})
        return [], "unavailable", fetched_at
    await db.nvd_cache.update_one(
        {"cpe": cpe23},
        {
            "$set": {
                "cpe": cpe23,
                "cves": [],
                "status": "unavailable",
                "fetched_at": fetched_at,
                "expires_at": negative_expiry,
                "last_error_at": now,
            }
        },
        upsert=True,
    )
    return [], "unavailable", fetched_at
