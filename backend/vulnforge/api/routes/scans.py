from __future__ import annotations

import hashlib
import threading
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from vulnforge.analysis.analyser import load_results
from vulnforge.analysis.retest import compare_scans
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.scope.validator import Decision, validate
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/scans", tags=["scans"])

SCAN_USER_WINDOW_SECONDS = 10
_rate_lock = threading.Lock()
_scan_create_events: dict[str, list[datetime]] = {}


def reset_scan_rate_limiter() -> None:
    with _rate_lock:
        _scan_create_events.clear()


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(min_length=1, max_length=128)
    profile: str = Field(pattern="^(quick|standard)$")
    web: bool = False
    active_web: bool = False
    confirm_name: str | None = Field(default=None, max_length=200)
    confirm_target_name: str | None = Field(default=None, max_length=200)
    parent_scan_id: str | None = Field(default=None, max_length=128)


class RetestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile: str | None = Field(default=None, pattern="^(quick|standard)$")
    web: bool | None = None
    active_web: bool | None = None
    confirm_name: str | None = Field(default=None, max_length=200)
    confirm_target_name: str | None = Field(default=None, max_length=200)


def _now() -> datetime:
    return datetime.now(UTC)


def _decision(kind: str, value: str, settings: Settings) -> Decision:
    return validate(
        value,
        kind,
        allowed_cidrs=settings.scope_allowed_cidrs,
        deny_cidrs=settings.scope_deny_cidrs,
    )


def _scan_id(target_id: str, ts: datetime) -> str:
    salt = f"{target_id}|{ts.isoformat()}|{_now().timestamp()}"
    return "scan_" + hashlib.sha256(salt.encode()).hexdigest()[:16]


def _check_user_rate(user_sub: str, now: datetime) -> None:
    cutoff = now - timedelta(seconds=SCAN_USER_WINDOW_SECONDS)
    with _rate_lock:
        kept = [t for t in _scan_create_events.get(user_sub, []) if t > cutoff]
        if kept and (now - kept[-1]).total_seconds() < SCAN_USER_WINDOW_SECONDS:
            retry_after = max(
                1, int(SCAN_USER_WINDOW_SECONDS - (now - kept[-1]).total_seconds()) + 1
            )
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="at most one new scan per user per 10 seconds",
                headers={"Retry-After": str(retry_after)},
            )


def _record_user_rate(user_sub: str, now: datetime) -> None:
    with _rate_lock:
        _scan_create_events.setdefault(user_sub, []).append(now)


async def _create_scan_doc(
    db: Any,
    *,
    target: dict[str, Any] | None,
    profile: str,
    web: bool,
    active_web: bool,
    confirm_name: str | None,
    confirm_target_name: str | None,
    parent_scan_id: str | None,
    user: dict[str, Any],
    settings: Settings,
    request: Request,
) -> dict[str, Any]:
    if not target or not target.get("active", False):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active target not found")
    actor = str(user.get("sub"))
    ip = request.client.host if request.client else None
    now = _now()
    target_id = str(target["target_id"])
    decision = _decision(str(target["kind"]), str(target["value"]), settings)
    scope_entry = {
        "stage": "scan_create",
        "allowed": bool(decision.allowed),
        "reasons": list(decision.reasons),
        "ts": now,
        "normalised": decision.normalised,
        "addresses": decision.addresses,
    }
    await write_audit_log(
        db,
        actor=actor,
        action="scope_decision",
        target=str(target["value"])[:200],
        result="allow" if decision.allowed else "deny",
        ip=ip,
        details={
            "stage": "scan_create",
            "kind": target["kind"],
            "target_id": target_id,
            "parent_scan_id": parent_scan_id,
            "reasons": decision.reasons,
            "normalised": decision.normalised,
            "addresses": decision.addresses,
        },
    )
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "Target is out of scope", "reasons": decision.reasons},
        )
    if active_web:
        raw_tags = target.get("tags", [])
        tags = raw_tags if isinstance(raw_tags, list) else []
        if "intentionally_vulnerable" not in tags:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Active web scan requires intentionally_vulnerable tag",
            )
        typed = (confirm_target_name or confirm_name or "").strip()
        if typed != str(target.get("name", "")):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Active scan requires confirm_target_name matching target name",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active ZAP scanning is disabled in this deployment (passive only)",
        )
    if web and str(target.get("kind")) != "url":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Web scan requires a URL target",
        )

    active_status = {"status": {"$in": ["queued", "running", "scanned", "analysing"]}}
    existing = await db.scan_jobs.find_one({"target_id": target_id, **active_status})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Target already has an active scan",
        )
    any_active = await db.scan_jobs.find_one(active_status)
    if any_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Another scan is already active"
        )

    _check_user_rate(actor, now)
    scan_id = _scan_id(target_id, now)
    scope_checks: list[dict[str, Any]] = []
    for prev in target.get("scope_checks") or []:
        if isinstance(prev, dict) and prev.get("stage") == "registration":
            scope_checks.append(dict(prev))
            break
    scope_checks.append(scope_entry)
    doc: dict[str, Any] = {
        "scan_id": scan_id,
        "target_id": target_id,
        "target_snapshot": {
            "name": target.get("name"),
            "kind": target.get("kind"),
            "value": decision.normalised,
            "addresses": decision.addresses,
            "tags": target.get("tags", []),
            "criticality": target.get("criticality", "medium"),
        },
        "profile": profile,
        "web": bool(web),
        "active_web": False,
        "status": "queued",
        "cancel_requested": False,
        "lease": {"worker": None, "until": None},
        "scope_checks": scope_checks,
        "tool_versions": {},
        "tool_errors": {},
        "coverage": {"nmap": "pending", "zap": "pending" if web else "skipped"},
        "parent_scan_id": parent_scan_id,
        "stats": {},
        "error": None,
        "created_by": actor,
        "created_at": now,
        "started_at": None,
        "finished_at": None,
    }
    await db.scan_jobs.insert_one(doc)
    _record_user_rate(actor, now)
    await write_audit_log(
        db,
        actor=actor,
        action="scan_create",
        target=scan_id,
        result="success",
        ip=ip,
        details={
            "target_id": target_id,
            "profile": profile,
            "web": bool(web),
            "parent_scan_id": parent_scan_id,
        },
    )
    out = dict(doc)
    out.pop("_id", None)
    return out


@router.get("")
async def list_scans(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    items: list[dict[str, Any]] = []
    async for doc in db.scan_jobs.find({}, {"_id": 0}).sort("created_at", -1).limit(200):
        items.append(doc)
    return {"items": items}


@router.get("/{scan_id}")
async def get_scan(
    scan_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    doc = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    results: list[dict[str, Any]] = []
    async for r in db.scan_results.find({"scan_id": scan_id}, {"_id": 0}).sort("idx", 1).limit(200):
        results.append(r)
    return {"scan": doc, "results": results}


@router.get("/{scan_id}/results")
async def get_scan_results(
    scan_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    job = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0})
    if not job:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    nmap_data, zap_data = await load_results(db, scan_id)
    hosts = nmap_data["hosts"]
    for h in hosts:
        h["ports"].sort(key=lambda p: int(p.get("port") or 0))
    zap_view = None
    if zap_data is not None:
        zap_meta_raw = job.get("zap_meta")
        zap_meta: dict[str, Any] = zap_meta_raw if isinstance(zap_meta_raw, dict) else {}
        cov_raw = job.get("coverage")
        cov: dict[str, Any] = cov_raw if isinstance(cov_raw, dict) else {}
        tv_raw = job.get("tool_versions")
        tv: dict[str, Any] = tv_raw if isinstance(tv_raw, dict) else {}
        zap_view = {
            "coverage": cov.get("zap") or zap_meta.get("coverage") or "complete",
            "version": tv.get("zap") or zap_meta.get("version"),
            "alert_count": len(zap_data.get("alerts") or []),
            "out_of_scope_alerts_ignored": zap_meta.get("out_of_scope_alerts_ignored", 0),
            "alerts_truncated": zap_meta.get("alerts_truncated", False),
            "alerts": (zap_data.get("alerts") or [])[:500],
        }
    return {
        "scan_id": scan_id,
        "target_id": job.get("target_id"),
        "status": job.get("status"),
        "profile": job.get("profile"),
        "web": job.get("web"),
        "coverage": job.get("coverage", {}),
        "tool_versions": job.get("tool_versions", {}),
        "tool_errors": job.get("tool_errors", {}),
        "error": job.get("error"),
        "scope_checks": job.get("scope_checks", []),
        "stats": job.get("stats", {}),
        "nvd_status": job.get("nvd_status"),
        "kev_status": job.get("kev_status"),
        "kev_catalog_date": job.get("kev_catalog_date"),
        "unassessed_services": job.get("unassessed_services", []),
        "not_comparable": job.get("not_comparable", []),
        "cve_truncation": job.get("cve_truncation", []),
        "hosts": hosts,
        "zap": zap_view,
    }


@router.post("")
async def create_scan(
    payload: ScanCreate,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    target = await db.targets.find_one({"target_id": payload.target_id})
    parent_id = payload.parent_scan_id
    if parent_id:
        parent = await db.scan_jobs.find_one({"scan_id": parent_id}, {"_id": 0, "target_id": 1})
        if not parent:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Parent scan not found"
            )
        if str(parent.get("target_id")) != payload.target_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Parent scan must belong to the same target",
            )
    return await _create_scan_doc(
        db,
        target=target,
        profile=payload.profile,
        web=payload.web,
        active_web=payload.active_web,
        confirm_name=payload.confirm_name,
        confirm_target_name=payload.confirm_target_name,
        parent_scan_id=parent_id,
        user=user,
        settings=settings,
        request=request,
    )


@router.post("/{scan_id}/cancel")
async def cancel_scan(
    scan_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    scan = await db.scan_jobs.find_one({"scan_id": scan_id})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan.get("status") not in {"queued", "running"}:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Scan is not active")
    now = _now()
    updates: dict[str, Any] = {"cancel_requested": True, "cancel_requested_at": now}
    if scan.get("status") == "queued":
        updates.update(
            {
                "status": "cancelled",
                "finished_at": now,
                "error": "cancelled_before_start",
                "coverage": {"nmap": "skipped", "zap": "skipped"},
            }
        )
    filt = {"_id": scan["_id"]} if scan.get("_id") is not None else {"scan_id": scan_id}
    await db.scan_jobs.update_one(filt, {"$set": updates})
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="scan_cancel",
        target=scan_id,
        result="success",
        ip=request.client.host if request.client else None,
        details={"previous_status": scan.get("status"), "cancel_requested": True},
    )
    updated = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0})
    return updated or {"scan_id": scan_id, "cancel_requested": True}


@router.post("/{scan_id}/retest")
async def retest_scan(
    scan_id: str,
    payload: RetestCreate,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    parent = await db.scan_jobs.find_one({"scan_id": scan_id})
    if not parent:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    target = await db.targets.find_one({"target_id": parent.get("target_id")})
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    if not target.get("active", False):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target is not active")
    profile = payload.profile or str(parent.get("profile") or "quick")
    web = payload.web if payload.web is not None else bool(parent.get("web"))
    active_web = bool(payload.active_web) if payload.active_web is not None else False
    return await _create_scan_doc(
        db,
        target=target,
        profile=profile,
        web=web,
        active_web=active_web,
        confirm_name=payload.confirm_name,
        confirm_target_name=payload.confirm_target_name,
        parent_scan_id=scan_id,
        user=user,
        settings=settings,
        request=request,
    )


async def _check_pair(db: Any, a_id: str, b_id: str) -> None:
    scan_a = await db.scan_jobs.find_one({"scan_id": a_id}, {"_id": 0, "target_id": 1})
    scan_b = await db.scan_jobs.find_one({"scan_id": b_id}, {"_id": 0, "target_id": 1})
    if not scan_a or not scan_b:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan_a.get("target_id") != scan_b.get("target_id"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scans must belong to the same target",
        )


@router.get("/{scan_id}/compare")
async def compare_scan(
    scan_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    baseline: str = Query(min_length=1, max_length=128),
) -> dict[str, Any]:
    db = get_db(settings)
    await _check_pair(db, baseline, scan_id)
    return await compare_scans(db, baseline, scan_id)


@router.get("/{a}/compare/{b}")
async def compare_scans_endpoint(
    a: str,
    b: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    await _check_pair(db, a, b)
    return await compare_scans(db, a, b)
