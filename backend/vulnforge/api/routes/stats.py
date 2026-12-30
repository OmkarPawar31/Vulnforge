from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from vulnforge.analysis.kev import kev_meta
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/stats", tags=["stats"])


def _clean(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _clean(v) for k, v in obj.items() if k != "_id"}
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    return obj


@router.get("/overview")
async def stats_overview(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> JSONResponse:
    db = get_db(settings)
    targets_total = 0
    targets_active = 0
    async for t in db.targets.find({}, {"_id": 0}):
        targets_total += 1
        if t.get("active"):
            targets_active += 1

    scans_total = 0
    by_status: dict[str, int] = {}
    recent_scans: list[dict[str, Any]] = []
    async for s in db.scan_jobs.find({}, {"_id": 0}):
        scans_total += 1
        st = str(s.get("status") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        recent_scans.append(s)
    recent_scans.sort(key=lambda s: str(s.get("created_at") or ""), reverse=True)

    findings_by_state: dict[str, int] = {}
    findings_by_sev_open: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_band: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    open_ranked = 0
    open_kev = 0
    info_count = 0
    async for f in db.findings.find({}, {"_id": 0}):
        st = str(f.get("state") or "suspected")
        findings_by_state[st] = findings_by_state.get(st, 0) + 1
        sev = str(f.get("severity") or "low")
        if sev == "info":
            info_count += 1
            continue
        if st not in {"suspected", "validated"}:
            continue
        open_ranked += 1
        if sev in findings_by_sev_open:
            findings_by_sev_open[sev] += 1
        risk = f.get("risk")
        band = str((risk.get("band") if isinstance(risk, dict) else None) or "low")
        if band in by_band:
            by_band[band] += 1
        kev = f.get("kev")
        if isinstance(kev, dict) and kev.get("listed"):
            open_kev += 1

    meta = await kev_meta(db)
    scanner_online = False
    sys_col = getattr(db, "worker_status", None)
    if sys_col is not None and hasattr(sys_col, "find_one"):
        sd = await sys_col.find_one({"_id": "scanner_worker"}) or {}
        ls = sd.get("last_seen")
        if isinstance(ls, datetime):
            if ls.tzinfo is None:
                ls = ls.replace(tzinfo=UTC)
            scanner_online = 0 <= (datetime.now(UTC) - ls).total_seconds() <= 30

    body = {
        "targets": {"total": targets_total, "active": targets_active},
        "scans": {
            "total": scans_total,
            "by_status": by_status,
            "recent": recent_scans[:8],
        },
        "findings": {
            "open_ranked": open_ranked,
            "by_severity_open": findings_by_sev_open,
            "by_band_open": by_band,
            "by_state": findings_by_state,
            "kev_listed_open": open_kev,
            "info": info_count,
        },
        "kev": {
            "status": meta.get("status") or "unknown",
            "catalog_version": meta.get("catalog_version"),
            "date_released": meta.get("date_released"),
            "fetched_at": meta.get("fetched_at"),
            "count": meta.get("count"),
        },
        "zap": {"mode": "passive_only", "active_enabled": False},
        "scanner_online": scanner_online,
    }
    return JSONResponse(content=_clean(body))
