from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse

from vulnforge.analysis.retest import compare_scans
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.reporting.report import build_report
from vulnforge.security.rbac import require_roles

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/scan/{scan_id}")
async def get_scan_report(
    scan_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    user: Annotated[dict[str, Any], Depends(require_roles("admin", "tester", "viewer"))],
    baseline: str | None = Query(default=None, max_length=128),
) -> Any:
    db = get_db(settings)
    scan = await db.scan_jobs.find_one({"scan_id": scan_id}, {"_id": 0})
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    rows: list[dict[str, Any]] = []
    async for doc in db.scan_findings.find({"scan_id": scan_id}, {"_id": 0}):
        rows.append(doc)

    def _risk_sort_key(r: dict[str, Any]) -> float:
        score = r.get("risk_score")
        return -float(score) if isinstance(score, (int, float)) else 0.0

    rows.sort(key=_risk_sort_key)
    rows = rows[:2000]

    target_docs = {}
    async for f in db.findings.find({"target_id": scan.get("target_id")}, {"_id": 0}):
        target_docs[str(f.get("fingerprint"))] = dict(f)

    findings: list[dict[str, Any]] = []
    for r in rows:
        d = target_docs.get(str(r.get("fingerprint")), {})
        merged = {**d, **r}
        state_at_scan = r.get("state_at_scan") or d.get("state") or "suspected"
        merged["state"] = state_at_scan
        merged["current_state"] = d.get("state") or state_at_scan
        d_risk = d.get("risk")
        merged["risk"] = (
            {
                "score": r.get("risk_score"),
                "band": None,
                "factors": d_risk.get("factors", []) if isinstance(d_risk, dict) else [],
            }
            if r.get("risk_score") is not None and d.get("state") != state_at_scan
            else (d.get("risk") or {"score": r.get("risk_score"), "band": None, "factors": []})
        )
        merged["evidence"] = d.get("evidence") or r.get("title")
        findings.append(merged)

    target_doc = await db.targets.find_one({"target_id": scan.get("target_id")}, {"_id": 0}) or {}
    comparison = None
    if baseline:
        base = await db.scan_jobs.find_one({"scan_id": baseline}, {"_id": 0, "target_id": 1})
        if not base:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Baseline scan not found"
            )
        if base.get("target_id") != scan.get("target_id"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Scans must belong to the same target",
            )
        comparison = await compare_scans(db, baseline, scan_id)
    report = build_report(scan, findings, comparison, target=target_doc, settings=settings)
    fmt_md = (
        "text/markdown" in (request.headers.get("accept") or "")
        or request.query_params.get("format") == "md"
    )
    await write_audit_log(
        db,
        actor=str(user.get("sub")),
        action="report_view",
        target=scan_id,
        result="success",
        ip=request.client.host if request.client else None,
        details={"format": "markdown" if fmt_md else "json", "baseline": baseline},
    )
    if fmt_md:
        return PlainTextResponse(report["markdown"], media_type="text/markdown")
    return report
