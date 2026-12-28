from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from vulnforge.analysis.fingerprint import clean_text
from vulnforge.config import Settings

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_TTL_DAYS = 7
_CPE22 = re.compile(r"^cpe:/([a-z]):(.+)$")
_UNESCAPE = re.compile(r"\\(.)")


def cpe22_to_23(cpe: object) -> str | None:
    raw = clean_text(cpe, 300)
    if raw.startswith("cpe:2.3:"):
        parts = raw.split(":")
        return raw if len(parts) == 13 else None
    m = _CPE22.match(raw)
    if not m:
        return None
    part, rest = m.group(1), m.group(2)
    chunks = re.split(r"(?<!\\):", rest)
    fields = [_UNESCAPE.sub(r"\\(.)", r"\1", f) for f in chunks[:11]]
    while len(fields) < 11:
        fields.append("*")
    fields = [f if f else "*" for f in fields]
    return "cpe:2.3:" + ":".join([part, *fields])


def _cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        items = metrics.get(key)
        if isinstance(items, list) and items:
            data = items[0].get("cvssData") or {}
            score = data.get("baseScore")
            try:
                return float(score), str(data.get("vectorString") or ""), key
            except (TypeError, ValueError):
                return None, None, key
    return None, None, None


def parse_cves(payload: dict[str, Any], max_desc: int = 300) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        cid = clean_text(cve.get("id"), 40)
        if not cid.startswith("CVE-"):
            continue
        descriptions = cve.get("descriptions") or []
        desc = next((d.get("value") for d in descriptions if d.get("lang") == "en"), None)
        if not desc and descriptions:
            desc = descriptions[0].get("value")
        score, vector, metric = _cvss(cve.get("metrics") or {})
        cwe = None
        for w in cve.get("weaknesses") or []:
            for d in w.get("description") or []:
                val = clean_text(d.get("value"), 40)
                if val.startswith("CWE-"):
                    cwe = val
                    break
            if cwe:
                break
        refs = [
            clean_text(r.get("url"), 500)
            for r in (cve.get("references") or [])[:5]
            if clean_text(r.get("url"), 500)
        ]
        out.append(
            {
                "cve_id": cid,
                "cvss": {"score": score, "vector": vector, "version": metric},
                "description": clean_text(desc, max_desc),
                "published": clean_text(cve.get("published"), 40),
                "cwe": cwe,
                "references": refs,
            }
        )
    return out


class NvdClient:
    def __init__(self, settings: Settings) -> None:
        self.api_key = clean_text(getattr(settings, "nvd_api_key", ""), 200)
        self.delay = 0.6 if self.api_key else 6.0
        self.timeout = 12.0

    async def fetch_cpe(self, cpe23: str, max_pages: int = 5) -> tuple[list[dict[str, Any]], str]:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        results: list[dict[str, Any]] = []
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                for page in range(max_pages):
                    if page:
                        await asyncio.sleep(self.delay)
                    params: dict[str, Any] = {
                        "cpeName": cpe23,
                        "resultsPerPage": 200,
                        "startIndex": page * 200,
                    }
                    r = await client.get(NVD_BASE, params=params, headers=headers)
                    r.raise_for_status()
                    body = r.json()
                    results.extend(parse_cves(body))
                    total = int(body.get("totalResults", 0))
                    if len(results) >= total or not body.get("vulnerabilities"):
                        break
            return results, "ok"
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            return results, "unavailable"


async def cached_cves(
    db: Any, cpe23: str, settings: Settings
) -> tuple[list[dict[str, Any]], str, datetime | None]:
    cached = await db.nvd_cache.find_one({"cpe": cpe23})
    now = datetime.now(UTC)
    if cached and cached.get("status") == "ok" and cached.get("expires_at", now) > now:
        return list(cached.get("cves", [])), "ok", cached.get("fetched_at")
    client = NvdClient(settings)
    cves, status = await client.fetch_cpe(cpe23)
    fetched_at = now if status == "ok" else (cached or {}).get("fetched_at")
    await db.nvd_cache.update_one(
        {"cpe": cpe23},
        {
            "$set": {
                "cpe": cpe23,
                "cves": cves if status == "ok" else list((cached or {}).get("cves", [])),
                "status": status,
                "fetched_at": fetched_at,
                "expires_at": now + timedelta(days=CACHE_TTL_DAYS) if status == "ok" else now,
            }
        },
        upsert=True,
    )
    return cves, status, fetched_at
