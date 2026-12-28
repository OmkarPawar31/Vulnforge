from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from pymongo import ReturnDocument

from vulnforge.analysis.findings import (
    build_cve_candidates,
    build_web_candidates,
    merge_findings,
    persist_findings,
)
from vulnforge.analysis.kev import ensure_kev
from vulnforge.config import Settings, get_settings
from vulnforge.db.client import get_db
from vulnforge.db.repositories import write_audit_log

logger = logging.getLogger("vulnforge.analyser")
ANALYSIS_LEASE_SECONDS = 60
POLL_SECONDS = 2


async def _mark_analysis_lost(db: Any) -> int:
    now = datetime.now(UTC)
    res = await db.scan_jobs.update_many(
        {"status": "analysing", "analysis_lease.until": {"$lt": now}},
        {
            "$set": {
                "status": "failed",
                "error": "analysis_worker_lost",
                "finished_at": now,
            }
        },
    )
    return int(getattr(res, "modified_count", 0) or 0)


async def claim_analysis_job(db: Any) -> dict[str, Any] | None:
    now = datetime.now(UTC)
    doc = await db.scan_jobs.find_one_and_update(
        {"status": "scanned"},
        {
            "$set": {
                "status": "analysing",
                "analysis_started_at": now,
                "analysis_lease": {
                    "worker": "api-analyser",
                    "until": now + timedelta(seconds=ANALYSIS_LEASE_SECONDS),
                },
                "error": None,
            }
        },
        sort=[("created_at", 1)],
        return_document=ReturnDocument.AFTER,
    )
    return dict(doc) if doc else None


async def load_results(db: Any, scan_id: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    nmap: dict[str, Any] = {}
    zap: dict[str, Any] | None = None
    async for doc in db.scan_results.find({"scan_id": scan_id}, {"_id": 0}).sort("idx", 1):
        payload = doc.get("payload") or {}
        if doc.get("kind") == "nmap":
            nmap = dict(payload)
        elif doc.get("kind") == "zap":
            zap = dict(payload)
    return nmap, zap


async def analyse_scan(db: Any, scan: dict[str, Any], settings: Settings) -> dict[str, Any]:
    scan_id = str(scan["scan_id"])
    target_id = str(scan["target_id"])
    target = await db.targets.find_one({"target_id": target_id})
    criticality = str((target or {}).get("criticality") or "medium")
    nmap_result, zap_result = await load_results(db, scan_id)
    kev_status, kev_meta = await ensure_kev(db)
    cve_candidates, unassessed, nvd_info = await build_cve_candidates(
        db, target_id, nmap_result, settings
    )
    web_candidates = build_web_candidates(zap_result or {}, target_id)
    findings = merge_findings([*cve_candidates, *web_candidates])
    summary = await persist_findings(
        db, scan=scan, findings=findings, criticality=criticality
    )
    stats = dict(scan.get("stats") or {})
    stats.update(
        {
            "findings": summary["findings"],
            "ranked_findings": summary["ranked_findings"],
            "info_findings": summary["info_findings"],
            "cve_matches": summary["cve_matches"],
            "web_alerts": summary["web_alerts"],
            "kev_matches": summary["kev_matches"],
            "resolved": summary["resolved"],
            "not_comparable": len(summary["not_comparable"]),
        }
    )
    await db.scan_jobs.update_one(
        {"_id": scan["_id"]},
        {
            "$set": {
                "status": "completed",
                "finished_at": datetime.now(UTC),
                "stats": stats,
                "unassessed_services": unassessed[:100],
                "not_comparable": summary["not_comparable"][:100],
                "nvd_status": nvd_info["nvd_status"],
                "nvd_fetched_at": nvd_info["nvd_fetched_at"],
                "kev_status": kev_status,
                "kev_catalog_date": kev_meta.get("catalog_version") or kev_meta.get("date_released"),
                "analysis_lease": None,
            }
        },
    )
    await write_audit_log(
        db,
        actor="api-analyser",
        action="analysis_complete",
        target=scan_id,
        result="completed",
        details={
            **stats,
            "nvd_status": nvd_info["nvd_status"],
            "kev_status": kev_status,
            "kev_catalog_date": kev_meta.get("catalog_version"),
        },
    )
    return stats


async def analyser_loop(settings: Settings | None = None) -> None:
    settings = settings or get_settings()
    db = get_db(settings)
    lost = await _mark_analysis_lost(db)
    if lost:
        logger.warning("marked %s expired analysing jobs as analysis_worker_lost", lost)
    while True:
        job: dict[str, Any] | None = None
        try:
            await _mark_analysis_lost(db)
            job = await claim_analysis_job(db)
            if job is None:
                await asyncio.sleep(POLL_SECONDS)
                continue
            logger.info("analysing scan %s", job.get("scan_id"))
            await analyse_scan(db, job, settings)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("analysis error")
            if job is not None:
                try:
                    await db.scan_jobs.update_one(
                        {"_id": job["_id"], "status": "analysing"},
                        {
                            "$set": {
                                "status": "failed",
                                "error": "analysis_failed",
                                "finished_at": datetime.now(UTC),
                                "analysis_lease": None,
                            }
                        },
                    )
                except Exception:
                    logger.exception("failed to mark analysis failure")
            await asyncio.sleep(POLL_SECONDS)
