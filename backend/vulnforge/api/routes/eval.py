from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import MAX_PAGE_SIZE, decode_cursor, encode_cursor
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/eval", tags=["eval"])


def _clean(obj: Any) -> Any:
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _clean(v) for k, v in obj.items() if k != "_id"}
    if isinstance(obj, list):
        return [_clean(v) for v in obj]
    return obj


@router.get("/runs")
async def list_eval_runs(
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    cursor: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=MAX_PAGE_SIZE),
) -> JSONResponse:
    db = get_db(settings)
    try:
        offset_list = decode_cursor(cursor) if cursor else [0]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid cursor") from exc
    offset = int(offset_list[0]) if offset_list else 0
    rows: list[dict[str, Any]] = []
    async for doc in db.eval_runs.find({}):
        d = dict(doc)
        d.pop("raw", None)
        rows.append(_clean(d))
    rows.sort(key=lambda r: str(r.get("started_at") or ""), reverse=True)
    page = rows[offset : offset + limit]
    nxt = offset + limit
    return JSONResponse(
        content={
            "items": page,
            "next_cursor": encode_cursor([nxt]) if nxt < len(rows) else None,
        }
    )


@router.get("/runs/{run_id}")
async def get_eval_run(
    run_id: str,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
) -> JSONResponse:
    db = get_db(settings)
    doc = await db.eval_runs.find_one({"run_id": run_id})
    if not doc:
        raise HTTPException(status_code=404, detail="Evaluation run not found")
    return JSONResponse(content=_clean(dict(doc)))
