from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from vulnforge.analysis.kev import is_fresh, kev_meta
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.security.rbac import require_roles

router = APIRouter(tags=["system"])


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/system/status")
async def system_status(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin"))],
) -> JSONResponse:
    db = get_db(settings)
    now = datetime.now(UTC)
    sys_doc: dict[str, Any] = {}
    sys_col = getattr(db, "worker_status", None)
    if sys_col is not None and hasattr(sys_col, "find_one"):
        sys_doc = await sys_col.find_one({"_id": "scanner_worker"}) or {}
    last_seen = sys_doc.get("last_seen")
    online = False
    age_s: float | None = None
    if isinstance(last_seen, datetime):
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=UTC)
        age_s = round((now - last_seen).total_seconds(), 1)
        online = 0 <= age_s <= 30

    meta = await kev_meta(db)
    last_zap_job = await db.scan_jobs.find_one(
        {"coverage.zap": {"$in": ["complete", "partial", "failed"]}},
        {
            "_id": 0,
            "scan_id": 1,
            "coverage": 1,
            "tool_versions": 1,
            "finished_at": 1,
            "zap_meta": 1,
        },
        sort=[("finished_at", -1)],
    )
    if last_zap_job is None:
        async for j in db.scan_jobs.find(
            {}, {"_id": 0, "scan_id": 1, "coverage": 1, "tool_versions": 1, "finished_at": 1}
        ):
            cov = j.get("coverage")
            if isinstance(cov, dict) and cov.get("zap") in {"complete", "partial", "failed"}:
                last_zap_job = j
                break
    last_scan = await db.scan_jobs.find_one(
        {"nvd_status": {"$in": ["ok", "unavailable", "skipped"]}},
        {"_id": 0, "nvd_status": 1, "nvd_fetched_at": 1, "kev_status": 1},
        sort=[("finished_at", -1)],
    )
    if last_scan is None:
        async for j in db.scan_jobs.find(
            {}, {"_id": 0, "nvd_status": 1, "nvd_fetched_at": 1, "kev_status": 1}
        ):
            if j.get("nvd_status") in {"ok", "unavailable"}:
                last_scan = j
                break

    mongo_ok = True
    cmd = getattr(db, "command", None)
    if cmd is not None:
        try:
            await cmd("ping")
        except Exception:  # noqa: BLE001
            mongo_ok = False

    body = {
        "status": "ok" if mongo_ok else "degraded",
        "time": now,
        "mongo": {"reachable": mongo_ok},
        "scanner": {
            "online": online,
            "worker_id": sys_doc.get("worker_id"),
            "last_seen": last_seen,
            "age_seconds": age_s,
            "note": "scanner updates worker_status in MongoDB every 5 s; "
            "absence after 30 s means worker is offline",
        },
        "kev": {
            "status": meta.get("status") or ("ok" if meta.get("fetched_at") else "unknown"),
            "catalog_version": meta.get("catalog_version"),
            "date_released": meta.get("date_released"),
            "count": meta.get("count"),
            "fetched_at": meta.get("fetched_at"),
            "stale": not is_fresh(meta),
        },
        "nvd": {
            "status": (last_scan or {}).get("nvd_status") or "not_queried_yet",
            "api_key_configured": bool(settings.nvd_api_key),
            "last_fetched_at": (last_scan or {}).get("nvd_fetched_at"),
        },
        "zap": {
            "active_web_enabled": False,
            "mode": "passive_only",
            "last_scan": last_zap_job,
            "isolation_note": "ZAP API is reachable only from the scanner "
            "on the internal lab network; status is inferred from scan jobs, "
            "not a direct API-to-ZAP call.",
        },
    }
    return JSONResponse(content=_jsonable(body))


def _jsonable(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _jsonable(v) for k, v in obj.items() if k != "_id"}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    return obj
