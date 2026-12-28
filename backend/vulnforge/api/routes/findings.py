from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/findings", tags=["findings"])


ALLOWED_STATES = {"suspected", "validated", "resolved", "false_positive", "open", "closed"}


class FindingStateUpdate(BaseModel):
    state: str = Field(pattern="^(suspected|validated|resolved|false_positive|open|closed)$")


def _clean(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    out.pop("_id", None)
    return out


@router.get("")
async def list_findings(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    target_id: str | None = Query(default=None, max_length=128),
    state: str | None = Query(default=None, pattern="^(suspected|validated|resolved|false_positive|open|closed)$"),
    severity: str | None = Query(default=None, pattern="^(info|low|medium|high|critical)$"),
    source: str | None = Query(default=None, pattern="^(nmap|zap|nvd|kev)$"),
) -> dict[str, Any]:
    db = get_db(settings)
    filt: dict[str, Any] = {}
    if target_id:
        filt["target_id"] = target_id
    if state:
        filt["state"] = state
    if severity:
        filt["severity"] = severity
    if source:
        filt["source"] = source
    items: list[dict[str, Any]] = []
    async for doc in db.findings.find(filt, {"_id": 0}).sort("last_seen", -1).limit(500):
        items.append(doc)
    return {"items": items}


@router.get("/by-scan/{scan_id}")
async def list_scan_findings(
    scan_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    items: list[dict[str, Any]] = []
    async for doc in (
        db.scan_findings.find({"scan_id": scan_id}, {"_id": 0}).sort("risk.score", -1).limit(500)
    ):
        items.append(doc)
    return {"items": items}


@router.patch("/{fingerprint}")
async def update_finding_state(
    fingerprint: str,
    payload: FindingStateUpdate,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    doc = await db.findings.find_one({"fingerprint": fingerprint})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    now = datetime.now(UTC)
    history = list(doc.get("state_history", []))
    history.append(
        {
            "state": payload.state,
            "by": str(user.get("sub")),
            "ts": now,
            "note": "manual_update",
            "scan_id": doc.get("last_scan_id"),
        }
    )
    await db.findings.update_one(
        {"fingerprint": fingerprint},
        {"$set": {"state": payload.state, "updated_at": now, "state_history": history[-50:]}},
    )
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="finding_state",
        target=fingerprint,
        result="success",
        ip=request.client.host if request.client else None,
        details={"state": payload.state, "previous_state": doc.get("state")},
    )
    updated = await db.findings.find_one({"fingerprint": fingerprint}, {"_id": 0})
    return _clean(updated or doc)
