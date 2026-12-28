from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse

from vulnforge.analysis.retest import compare_scans
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.reporting.report import build_report
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/scan/{scan_id}")
async def get_scan_report(
    scan_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    _user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    baseline: str | None = Query(default=None, max_length=128),
) -> Any:
    db = get_db(settings)
    scan = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    rows: list[dict[str, Any]] = []
    async for doc in (
        db.scan_findings.find({"scan_id": scan_id}, {"_id": 0}).sort("risk_score", -1).limit(1000)
    ):
        rows.append(doc)
    # enrich with current finding details
    fps = [r["fingerprint"] for r in rows if r.get("fingerprint")]
    details: dict[str, dict[str, Any]] = {}
    if fps:
        async for f in db.findings.find(
            {"target_id": scan.get("target_id"), "fingerprint": {"$in": fps}},
            {"_id": 0},
        ):
            details[str(f["fingerprint"])] = f
    findings: list[dict[str, Any]] = []
    for r in rows:
        d = details.get(str(r.get("fingerprint")), {})
        findings.append(
            {
                **d,
                **r,
                "risk": d.get("risk")
                or {"score": r.get("risk_score"), "band": None, "factors": []},
                "state": d.get("state") or r.get("state_at_scan"),
                "evidence": d.get("evidence") or r.get("title"),
            }
        )

    comparison = None
    if baseline:
        base = await db.scan_jobs.find_one({"scan_id": baseline}, {"_id": 0, "target_id": 1})
        if not base:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Baseline scan not found")
        if base.get("target_id") != scan.get("target_id"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Scans must belong to the same target",
            )
        comparison = await compare_scans(db, baseline, scan_id)
    report = build_report(scan, findings, comparison)
    if "text/markdown" in (request.headers.get("accept") or "") or request.query_params.get("format") == "md":
        return PlainTextResponse(report["markdown"], media_type="text/markdown")
    return report
