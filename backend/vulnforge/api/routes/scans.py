from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from vulnforge.analysis.retest import compare_scans
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.scope.validator import Decision, validate
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanCreate(BaseModel):
    target_id: str = Field(min_length=1, max_length=128)
    profile: str = Field(pattern="^(quick|standard)$")
    web: bool = False
    active_web: bool = False
    confirm_name: str | None = Field(default=None, max_length=200)
    parent_scan_id: str | None = Field(default=None, max_length=128)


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
    raw = f"{target_id}|{ts.isoformat()}".encode()
    return "scan_" + hashlib.sha256(raw).hexdigest()[:16]


@router.get("")
async def list_scans(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    items: list[dict[str, Any]] = []
    async for doc in db.scan_jobs.find({}, {"_id": 0}).sort("created_at", -1).limit(100):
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


@router.post("")
async def create_scan(
    payload: ScanCreate,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    target = await db.targets.find_one({"target_id": payload.target_id})
    if not target or not target.get("active", False):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Active target not found")

    # scope check 2 (scan creation)
    decision = _decision(str(target["kind"]), str(target["value"]), settings)
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="scope_decision",
        target=str(target["value"]),
        result="allow" if decision.allowed else "deny",
        ip=request.client.host if request.client else None,
        details={
            "stage": "scan_create",
            "kind": target["kind"],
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

    if payload.active_web:
        raw_tags = target.get("tags", [])
        tags = raw_tags if isinstance(raw_tags, list) else []
        if "intentionally_vulnerable" not in tags:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Active web scan requires intentionally_vulnerable tag",
            )
        if str(user.get("role")) not in {"admin", "tester"}:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        if (payload.confirm_name or "").strip() != str(target.get("name", "")):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Active scan requires confirm_name matching target name",
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Active ZAP scanning is not implemented yet",
        )

    if payload.web and str(target.get("kind")) != "url":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Web scan requires a URL target",
        )

    # one active scan per target / global lock
    active_status = {"status": {"$in": ["queued", "running"]}}
    existing = await db.scan_jobs.find_one({"target_id": payload.target_id, **active_status})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Target already has an active scan"
        )
    any_active = await db.scan_jobs.find_one(active_status)
    if any_active:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="Another scan is already active"
        )

    now = _now()
    scan_id = _scan_id(payload.target_id, now)
    parent_scan_id = None
    if payload.parent_scan_id:
        parent = await db.scan_jobs.find_one({"scan_id": payload.parent_scan_id}, {"_id": 0, "target_id": 1})
        if not parent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent scan not found")
        if str(parent.get("target_id")) != payload.target_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Parent scan must belong to the same target",
            )
        parent_scan_id = payload.parent_scan_id
    doc: dict[str, Any] = {
        "scan_id": scan_id,
        "target_id": payload.target_id,
        "target_snapshot": {
            "name": target.get("name"),
            "kind": target.get("kind"),
            "value": decision.normalised,
            "addresses": decision.addresses,
            "tags": target.get("tags", []),
        },
        "profile": payload.profile,
        "web": bool(payload.web),
        "active_web": bool(payload.active_web),
        "status": "queued",
        "cancel_requested": False,
        "lease": {"worker": None, "until": None},
        "scope_checks": [{"stage": "scan_create", "allowed": True, "reasons": [], "ts": now}],
        "tool_versions": {},
        "coverage": {"nmap": "pending", "zap": "pending" if payload.web else "skipped"},
        "parent_scan_id": parent_scan_id,
        "stats": {},
        "error": None,
        "created_by": str(user.get("sub")),
        "created_at": now,
        "started_at": None,
        "finished_at": None,
    }
    await db.scan_jobs.insert_one(doc)
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="scan_create",
        target=scan_id,
        result="success",
        ip=request.client.host if request.client else None,
        details={"target_id": payload.target_id, "profile": payload.profile},
    )
    doc.pop("_id", None)
    return doc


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
            {"status": "cancelled", "finished_at": now, "error": "cancelled_before_start"}
        )
    await db.scan_jobs.update_one({"_id": scan["_id"]}, {"$set": updates})
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="scan_cancel_request",
        target=scan_id,
        result="success",
        ip=request.client.host if request.client else None,
        details={"previous_status": scan.get("status")},
    )
    updated = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0})
    return updated or {"scan_id": scan_id, "cancel_requested": True}


@router.get("/{scan_id}/compare")
async def compare_scan(
    scan_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    baseline: str = Query(min_length=1, max_length=128),
) -> dict[str, Any]:
    db = get_db(settings)
    scan = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0, "target_id": 1})
    base = await db.scan_jobs.find_one({"scan_id": baseline}, {"_id": 0, "target_id": 1})
    if not scan or not base:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    if scan.get("target_id") != base.get("target_id"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Scans must belong to the same target",
        )
    return await compare_scans(db, baseline, scan_id)
