from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from vulnforge.analysis.fingerprint import clean_text

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_AGE_HOURS = 24


async def kev_meta(db: Any) -> dict[str, Any]:
    doc = await db.kev.find_one({"_id": "meta"})
    return dict(doc) if doc else {}


def is_fresh(meta: dict[str, Any], max_age_hours: int = MAX_AGE_HOURS) -> bool:
    fetched = meta.get("fetched_at")
    if not isinstance(fetched, datetime):
        return False
    if fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=UTC)
    return fetched + timedelta(hours=max_age_hours) > datetime.now(UTC)


async def refresh_kev(db: Any, *, timeout: float = 15.0) -> tuple[str, dict[str, Any]]:
    meta = await kev_meta(db)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.get(KEV_URL)
            r.raise_for_status()
            data = r.json()
        now = datetime.now(UTC)
        catalog_version = clean_text(data.get("catalogVersion"), 40)
        date_released = clean_text(data.get("dateReleased"), 40)
        count = 0
        for entry in data.get("vulnerabilities", []):
            cve_id = clean_text(entry.get("cveID"), 40)
            if not cve_id.startswith("CVE-"):
                continue
            count += 1
            await db.kev.update_one(
                {"cve_id": cve_id},
                {
                    "$set": {
                        "cve_id": cve_id,
                        "vendor_project": clean_text(entry.get("vendorProject"), 200),
                        "product": clean_text(entry.get("product"), 200),
                        "vulnerability_name": clean_text(entry.get("vulnerabilityName"), 500),
                        "date_added": clean_text(entry.get("dateAdded"), 40),
                        "required_action": clean_text(entry.get("requiredAction"), 1000),
                        "due_date": clean_text(entry.get("dueDate"), 40),
                    }
                },
                upsert=True,
            )
        new_meta = {
            "_id": "meta",
            "catalog_version": catalog_version,
            "date_released": date_released,
            "count": count,
            "fetched_at": now,
            "status": "ok",
        }
        await db.kev.update_one({"_id": "meta"}, {"$set": new_meta}, upsert=True)
        return "ok", new_meta
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        if meta:
            return "unavailable", meta
        return "unavailable", {"status": "unavailable", "fetched_at": None}


async def ensure_kev(db: Any) -> tuple[str, dict[str, Any]]:
    meta = await kev_meta(db)
    if is_fresh(meta):
        return "ok", meta
    return await refresh_kev(db)


async def kev_lookup(db: Any, cve_id: str) -> dict[str, Any] | None:
    doc = await db.kev.find_one({"cve_id": cve_id})
    return dict(doc) if doc else None
