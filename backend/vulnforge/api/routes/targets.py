from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.scope.validator import Decision, validate
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/targets", tags=["targets"])


class Attestation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirmed: bool
    basis: str = Field(pattern="^(owned|written_authorisation)$")
    authorised_by: str = Field(min_length=1, max_length=200)
    note: str = Field(default="", max_length=500)


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    kind: str = Field(pattern="^(ip|cidr|url)$")
    value: str = Field(min_length=1, max_length=200)
    tags: list[str] = Field(default_factory=list, max_length=20)
    criticality: str = Field(default="medium", pattern="^(low|medium|high)$")
    attestation: Attestation


class TargetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tags: list[str] | None = Field(default=None, max_length=20)
    criticality: str | None = Field(default=None, pattern="^(low|medium|high)$")
    active: bool | None = None


class ValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str = Field(pattern="^(ip|cidr|url)$")
    value: str = Field(min_length=1, max_length=200)


def _now() -> datetime:
    return datetime.now(UTC)


def _make_decision(kind: str, value: str, settings: Settings) -> Decision:
    return validate(
        value,
        kind,
        allowed_cidrs=settings.scope_allowed_cidrs,
        deny_cidrs=settings.scope_deny_cidrs,
    )


async def _audit_scope_decision(
    *,
    db: Any,
    request: Request,
    actor: str | None,
    stage: str,
    kind: str,
    value: str,
    decision: Decision,
) -> None:
    await write_audit_log(
        db,
        actor=actor,
        action="scope_decision",
        target=value[:200],
        result="allow" if decision.allowed else "deny",
        ip=request.client.host if request.client else None,
        details={
            "stage": stage,
            "kind": kind,
            "reasons": decision.reasons,
            "normalised": decision.normalised,
            "addresses": decision.addresses,
        },
    )


@router.post("/validate")
async def validate_target(
    payload: ValidateRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    decision = _make_decision(payload.kind, payload.value, settings)
    await _audit_scope_decision(
        db=db,
        request=request,
        actor=str(user.get("sub")),
        stage="validate_preview",
        kind=payload.kind,
        value=payload.value,
        decision=decision,
    )
    return decision.to_dict()


@router.get("")
async def list_targets(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    items: list[dict[str, Any]] = []
    async for doc in db.targets.find({}, {"_id": 0}).sort("created_at", -1).limit(200):
        items.append(doc)
    return {"items": items}


@router.post("")
async def create_target(
    payload: TargetCreate,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin"))],
) -> dict[str, Any]:
    if not payload.attestation.confirmed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Attestation confirmation is required"
        )
    db = get_db(settings)
    decision = _make_decision(payload.kind, payload.value, settings)
    await _audit_scope_decision(
        db=db,
        request=request,
        actor=str(user.get("sub")),
        stage="registration",
        kind=payload.kind,
        value=payload.value,
        decision=decision,
    )
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "Target is out of scope", "reasons": decision.reasons},
        )

    existing = await db.targets.find_one({"value": decision.normalised})
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Target already exists")
    target_id = (
        "tgt_" + hashlib.sha256(f"{payload.kind}|{decision.normalised}".encode()).hexdigest()[:16]
    )
    doc = {
        "target_id": target_id,
        "name": payload.name,
        "kind": payload.kind,
        "value": decision.normalised,
        "addresses": decision.addresses,
        "tags": sorted(set(payload.tags)),
        "criticality": payload.criticality,
        "scope_checks": [
            {
                "stage": "registration",
                "allowed": True,
                "reasons": list(decision.reasons),
                "ts": _now(),
                "normalised": decision.normalised,
                "addresses": list(decision.addresses),
            }
        ],
        "attestation": {
            "confirmed": True,
            "basis": payload.attestation.basis,
            "authorised_by": payload.attestation.authorised_by,
            "note": payload.attestation.note,
            "confirmed_by": str(user.get("sub")),
            "confirmed_at": _now(),
        },
        "active": True,
        "created_by": str(user.get("sub")),
        "created_at": _now(),
        "updated_at": _now(),
    }
    await db.targets.insert_one(doc)
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="target_create",
        target=target_id,
        result="success",
        ip=request.client.host if request.client else None,
        details={"value": decision.normalised, "kind": payload.kind},
    )
    doc.pop("_id", None)
    return doc


@router.patch("/{target_id}")
async def patch_target(
    target_id: str,
    payload: TargetPatch,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin"))],
) -> dict[str, Any]:
    db = get_db(settings)
    target = await db.targets.find_one({"target_id": target_id})
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target not found")
    updates: dict[str, Any] = {}
    if payload.tags is not None:
        updates["tags"] = sorted(set(payload.tags))
    if payload.criticality is not None:
        updates["criticality"] = payload.criticality
    if payload.active is not None:
        updates["active"] = payload.active
    if not updates:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No changes")
    updates["updated_at"] = _now()
    filt = {"_id": target["_id"]} if target.get("_id") is not None else {"target_id": target_id}
    await db.targets.update_one(filt, {"$set": updates})
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="target_update",
        target=target_id,
        result="success",
        ip=request.client.host if request.client else None,
        details=updates,
    )
    updated = dict(target)
    updated.update(updates)
    updated.pop("_id", None)
    return updated
