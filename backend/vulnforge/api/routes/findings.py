from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from vulnforge.analysis.risk import compute_risk
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import (
    MAX_PAGE_SIZE,
    decode_cursor,
    encode_cursor,
    write_audit_log,
)
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/findings", tags=["findings"])

VALID_STATES = {"suspected", "validated", "false_positive", "resolved"}
MANUAL_TRANSITIONS: dict[str, set[str]] = {
    "suspected": {"validated", "false_positive"},
    "validated": {"suspected"},
    "false_positive": {"suspected"},
    "resolved": set(),
}
NOTE_REQUIRED_TRANSITIONS = {("suspected", "validated"), ("suspected", "false_positive")}


class FindingStateUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: str = Field(min_length=1, max_length=32)
    note: str | None = Field(default=None, max_length=2000)


def _clean(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    out.pop("_id", None)
    return out


def _reject_dollar_params(request: Request) -> None:
    for key in request.query_params:
        if key.startswith("$"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="query operators are not allowed",
            )


async def _targets_map(db: Any) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    async for t in db.targets.find({}, {"_id": 0}):
        out[str(t.get("target_id"))] = dict(t)
    return out


def _enrich(doc: dict[str, Any], targets: dict[str, dict[str, Any]]) -> dict[str, Any]:
    out = _clean(doc)
    t = targets.get(str(out.get("target_id"))) or {}
    out["target_name"] = t.get("name") or out.get("target_id")
    return out


def _sort_key(doc: dict[str, Any]) -> tuple[float, str]:
    risk = doc.get("risk") or {}
    score = risk.get("score")
    val = float(score) if isinstance(score, (int, float)) else 0.0
    return (-val, str(doc.get("fingerprint") or ""))


@router.get("")
async def list_findings(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    target_id: str | None = Query(default=None, max_length=128),
    target: str | None = Query(default=None, max_length=128),
    state: str | None = Query(default=None, max_length=32),
    severity: str | None = Query(default=None, max_length=20),
    kind: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, max_length=32),
    kev: bool | None = None,
    cursor: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
) -> dict[str, Any]:
    _reject_dollar_params(request)
    if state is not None and state not in VALID_STATES:
        raise HTTPException(status_code=400, detail="invalid state filter")
    if severity is not None and severity not in {"info", "low", "medium", "high", "critical"}:
        raise HTTPException(status_code=400, detail="invalid severity filter")
    if kind is not None and kind not in {"cve_match", "web_alert"}:
        raise HTTPException(status_code=400, detail="invalid kind filter")
    db = get_db(settings)
    eff_target = target_id or target
    try:
        offset_list = decode_cursor(cursor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid cursor") from exc
    offset = int(offset_list[0]) if offset_list and isinstance(offset_list[0], int) else 0
    if offset < 0:
        offset = 0

    targets = await _targets_map(db)
    matched: list[dict[str, Any]] = []
    async for doc in db.findings.find({}, {"_id": 0}):
        if eff_target and str(doc.get("target_id")) != eff_target:
            continue
        if state is not None and doc.get("state") != state:
            continue
        if severity is not None and doc.get("severity") != severity:
            continue
        if kind is not None and doc.get("kind") != kind:
            continue
        if source is not None and str(doc.get("source")) != source:
            continue
        kev_doc = doc.get("kev")
        if (
            kev is not None
            and bool(kev_doc.get("listed") if isinstance(kev_doc, dict) else False) is not kev
        ):
            continue
        matched.append(_enrich(doc, targets))
    matched.sort(key=_sort_key)
    total = len(matched)
    page = matched[offset : offset + limit]
    next_offset = offset + limit
    next_cursor = encode_cursor([next_offset]) if next_offset < total else None
    return {"items": page, "next_cursor": next_cursor, "total": total, "limit": limit}


@router.get("/by-scan/{scan_id}")
async def list_scan_findings(
    scan_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    current: dict[str, dict[str, Any]] = {}
    async for f in db.findings.find({}, {"_id": 0}):
        current[f"{f.get('target_id')}|{f.get('fingerprint')}"] = dict(f)
    items: list[dict[str, Any]] = []
    async for row in db.scan_findings.find({"scan_id": scan_id}, {"_id": 0}):
        key = f"{row.get('target_id')}|{row.get('fingerprint')}"
        full = current.get(key) or {}
        risk_score = row.get("risk_score")
        items.append(
            {
                **full,
                **{k: v for k, v in row.items() if k != "risk_score"},
                "risk": full.get("risk")
                or {
                    "score": risk_score,
                    "band": None,
                    "factors": [],
                },
                "state_at_scan": row.get("state_at_scan"),
                "current_state": full.get("state") or row.get("state_at_scan"),
            }
        )
    items.sort(
        key=lambda d: (
            -float(d["risk"]["score"])
            if isinstance(d.get("risk", {}).get("score"), (int, float))
            else 0.0
        )
    )
    return {"items": items[:1000]}


async def _find_doc(db: Any, ident: str) -> dict[str, Any] | None:
    async for doc in db.findings.find({}, {}):
        if doc.get("finding_id") == ident:
            return dict(doc)
    async for doc in db.findings.find({}, {}):
        if doc.get("fingerprint") == ident:
            return dict(doc)
    return None


@router.get("/{finding_id}")
async def get_finding(
    finding_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> dict[str, Any]:
    db = get_db(settings)
    doc = await _find_doc(db, finding_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    targets = await _targets_map(db)
    out = _enrich(doc, targets)
    out["state_history"] = list(doc.get("state_history") or [])
    return out


@router.patch("/{finding_id}")
async def update_finding_state(
    finding_id: str,
    payload: FindingStateUpdate,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester"))],
) -> dict[str, Any]:
    db = get_db(settings)
    doc = await _find_doc(db, finding_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    new_state = payload.state.strip()
    if new_state == "resolved":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="resolved is set only by the system after a completed retest",
        )
    if new_state not in VALID_STATES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid finding state")
    current_state = str(doc.get("state") or "suspected")
    allowed_next = MANUAL_TRANSITIONS.get(current_state, set())
    if new_state not in allowed_next:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"manual transition {current_state} -> {new_state} is not allowed",
        )
    note_clean = (payload.note or "").strip()
    if (current_state, new_state) in NOTE_REQUIRED_TRANSITIONS and not note_clean:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="a note (reason) is required for this transition",
        )
    targets = await _targets_map(db)
    target_doc = targets.get(str(doc.get("target_id"))) or {}
    criticality = str(target_doc.get("criticality") or "medium")
    now = datetime.now(UTC)
    history_raw = doc.get("state_history")
    history: list[dict[str, Any]] = (
        [dict(h) for h in history_raw if isinstance(h, dict)]
        if isinstance(history_raw, list)
        else []
    )
    history.append(
        {
            "state": new_state,
            "by": str(user.get("sub")),
            "ts": now,
            "note": note_clean[:1000] or "manual_update",
            "scan_id": doc.get("last_scan_id") or doc.get("last_seen_scan"),
        }
    )
    risk = compute_risk(
        kind=str(doc.get("kind") or "web_alert"),
        severity=str(doc.get("severity") or "low"),
        state=new_state,
        criticality=criticality,
        cvss_score=(doc.get("cvss") or {}).get("score")
        if isinstance(doc.get("cvss"), dict)
        else None,
        kev_listed=bool((doc.get("kev") or {}).get("listed")),
        tool_confidence=doc.get("tool_confidence"),
    )
    await db.findings.update_one(
        {"target_id": doc.get("target_id"), "fingerprint": doc.get("fingerprint")},
        {
            "$set": {
                "state": new_state,
                "risk": risk,
                "updated_at": now,
                "state_history": history[-100:],
            }
        },
    )
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="finding_state_change",
        target=str(doc.get("finding_id") or doc.get("fingerprint")),
        result="success",
        ip=request.client.host if request.client else None,
        details={
            "previous_state": current_state,
            "state": new_state,
            "from": current_state,
            "to": new_state,
            "note": note_clean[:500],
        },
    )
    updated = await _find_doc(db, finding_id)
    out = _enrich(updated or doc, targets)
    return out
