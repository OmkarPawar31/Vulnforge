from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from pymongo import UpdateOne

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


async def refresh_kev(
    db: Any, *, timeout: float = 15.0, kev_url: str | None = None
) -> tuple[str, dict[str, Any]]:
    meta = await kev_meta(db)
    url = kev_url or KEV_URL
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            r = await client.get(url)
            r.raise_for_status()
            data = r.json()
        if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
            raise ValueError("unexpected KEV feed shape")
        now = datetime.now(UTC)
        catalog_version = clean_text(data.get("catalogVersion"), 40)
        date_released = clean_text(data.get("dateReleased"), 40)
        ops: list[UpdateOne] = []
        count = 0
        for entry in data["vulnerabilities"]:
            if not isinstance(entry, dict):
                continue
            cve_id = clean_text(entry.get("cveID"), 40)
            if not cve_id.startswith("CVE-"):
                continue
            count += 1
            ops.append(
                UpdateOne(
                    {"cve_id": cve_id},
                    {
                        "$set": {
                            "cve_id": cve_id,
                            "vendor_project": clean_text(entry.get("vendorProject"), 200),
                            "vendor": clean_text(entry.get("vendorProject"), 200),
                            "product": clean_text(entry.get("product"), 200),
                            "vulnerability_name": clean_text(entry.get("vulnerabilityName"), 500),
                            "date_added": clean_text(entry.get("dateAdded"), 40),
                            "required_action": clean_text(entry.get("requiredAction"), 1000),
                            "due_date": clean_text(entry.get("dueDate"), 40),
                        }
                    },
                    upsert=True,
                )
            )
        if ops and hasattr(db.kev, "bulk_write"):
            await db.kev.bulk_write(ops)
        else:
            for op in ops:
                await db.kev.update_one(op._filter, op._doc, upsert=True)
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
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        now = datetime.now(UTC)
        if meta:
            await db.kev.update_one(
                {"_id": "meta"},
                {"$set": {"last_error_at": now, "last_error": exc.__class__.__name__}},
            )
            stale = dict(meta)
            stale["status"] = "unavailable"
            return "unavailable", stale
        return "unavailable", {"status": "unavailable", "fetched_at": None}


async def ensure_kev(db: Any, *, kev_url: str | None = None) -> tuple[str, dict[str, Any]]:
    meta = await kev_meta(db)
    last_err = meta.get("last_error_at")
    fetched = meta.get("fetched_at")
    if isinstance(fetched, datetime) and fetched.tzinfo is None:
        fetched = fetched.replace(tzinfo=UTC)
    if isinstance(last_err, datetime) and last_err.tzinfo is None:
        last_err = last_err.replace(tzinfo=UTC)
    failed_since_fetch = isinstance(last_err, datetime) and (
        not isinstance(fetched, datetime) or last_err > fetched
    )
    if is_fresh(meta) and meta.get("status") == "ok" and not failed_since_fetch:
        return "ok", meta
    return await refresh_kev(db, kev_url=kev_url)


async def kev_lookup(db: Any, cve_id: str) -> dict[str, Any] | None:
    doc = await db.kev.find_one({"cve_id": cve_id})
    return dict(doc) if doc else None


async def kev_index(db: Any) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    async for doc in db.kev.find({}, {"_id": 0}):
        cve_id = doc.get("cve_id")
        if cve_id:
            out[str(cve_id)] = dict(doc)
    return out
