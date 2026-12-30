from __future__ import annotations

import asyncio
import contextlib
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
ANALYSIS_LEASE_SECONDS = 900
HEARTBEAT_SECONDS = 20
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
                "analysis_lease": None,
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
    hosts_by_addr: dict[str, dict[str, Any]] = {}
    host_order: list[str] = []
    alerts: list[dict[str, Any]] = []
    zap_present = False
    zap_meta: dict[str, Any] = {}
    docs: list[dict[str, Any]] = []
    async for doc in db.scan_results.find({"scan_id": scan_id}, {"_id": 0}):
        docs.append(dict(doc))
    docs.sort(key=lambda d: int(d.get("idx") or 0))

    for doc in docs:
        kind = doc.get("kind")
        payload = doc.get("payload")
        if kind == "host":
            data = payload if isinstance(payload, dict) else doc
            addr = str(data.get("address") or doc.get("address") or "")
            if not addr:
                continue
            if addr not in hosts_by_addr:
                hosts_by_addr[addr] = {
                    "address": addr,
                    "state": data.get("state") or "unknown",
                    "ports": [],
                }
                host_order.append(addr)
            ports_map = {
                (int(p.get("port") or 0), str(p.get("proto") or "tcp")): p
                for p in hosts_by_addr[addr]["ports"]
            }
            for p in data.get("ports") or []:
                if isinstance(p, dict):
                    ports_map[(int(p.get("port") or 0), str(p.get("proto") or "tcp"))] = p
            hosts_by_addr[addr]["ports"] = list(ports_map.values())
        elif kind == "nmap" and isinstance(payload, dict):
            for h in payload.get("hosts") or []:
                if not isinstance(h, dict):
                    continue
                addr = str(h.get("address") or "")
                if not addr:
                    continue
                if addr not in hosts_by_addr:
                    hosts_by_addr[addr] = {
                        "address": addr,
                        "state": h.get("state") or "unknown",
                        "ports": [],
                    }
                    host_order.append(addr)
                hosts_by_addr[addr]["ports"].extend(h.get("ports") or [])
        elif kind == "zap_alert":
            zap_present = True
            if isinstance(payload, dict):
                alerts.append(dict(payload))
            else:
                alerts.append(
                    {
                        k: v
                        for k, v in doc.items()
                        if k not in {"scan_id", "kind", "idx", "coverage"}
                    }
                )
        elif kind == "zap" and isinstance(payload, dict):
            zap_present = True
            zap_meta.update({k: v for k, v in payload.items() if k != "alerts"})
            alerts.extend(a for a in payload.get("alerts") or [] if isinstance(a, dict))

    hosts = [hosts_by_addr[a] for a in host_order]
    zap = None
    if zap_present:
        zap = {**zap_meta, "alerts": alerts[:500], "alert_count": len(alerts[:500])}
    return {"hosts": hosts}, zap


async def _analysis_heartbeat(db: Any, job_filter: dict[str, Any], stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=HEARTBEAT_SECONDS)
        except TimeoutError:
            pass
        if stop.is_set():
            return
        try:
            now = datetime.now(UTC)
            await db.scan_jobs.update_one(
                job_filter,
                {"$set": {"analysis_lease.until": now + timedelta(seconds=ANALYSIS_LEASE_SECONDS)}},
            )
        except Exception:  # noqa: BLE001
            logger.warning("analysis heartbeat update failed")


async def analyse_scan(db: Any, scan: dict[str, Any], settings: Settings) -> dict[str, Any]:
    scan_id = str(scan["scan_id"])
    target_id = str(scan["target_id"])
    target = await db.targets.find_one({"target_id": target_id})
    criticality = str((target or {}).get("criticality") or "medium")
    job_filter: dict[str, Any] = (
        {"_id": scan["_id"]} if scan.get("_id") is not None else {"scan_id": scan_id}
    )
    stop_hb = asyncio.Event()
    hb_task = asyncio.create_task(_analysis_heartbeat(db, job_filter, stop_hb))
    try:
        nmap_result, zap_result = await load_results(db, scan_id)
        kev_status, kev_meta_doc = await ensure_kev(db)
        cve_candidates, unassessed, nvd_info = await build_cve_candidates(
            db,
            target_id,
            nmap_result,
            settings,
            kev_info={"status": kev_status, "meta": kev_meta_doc},
        )
        web_candidates = build_web_candidates(zap_result or {}, target_id)
        findings = merge_findings([*cve_candidates, *web_candidates])
        fresh_job = await db.scan_jobs.find_one(job_filter, {"_id": 0}) or {}
        scan_for_persist = {
            **scan,
            "coverage": fresh_job.get("coverage") or scan.get("coverage") or {},
            "nvd_status": nvd_info.get("nvd_status"),
            "status": "completed",
            "_analysis_completed": True,
        }
        summary = await persist_findings(
            db,
            scan=scan_for_persist,
            findings=findings,
            criticality=criticality,
        )
    finally:
        stop_hb.set()
        hb_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await hb_task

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
    finished = datetime.now(UTC)
    duration_s = stats.get("duration_s")
    started = scan.get("started_at")
    if isinstance(started, datetime):
        if started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        duration_s = round((finished - started).total_seconds(), 2)
        stats["duration_s"] = duration_s
    await db.scan_jobs.update_one(
        job_filter,
        {
            "$set": {
                "status": "completed",
                "finished_at": finished,
                "error": None,
                "stats": stats,
                "unassessed_services": unassessed[:200],
                "not_comparable": summary["not_comparable"][:200],
                "cve_truncation": nvd_info["cve_truncation"],
                "nvd_status": nvd_info["nvd_status"],
                "nvd_fetched_at": nvd_info["nvd_fetched_at"],
                "kev_status": nvd_info.get("kev_status") or kev_status,
                "kev_catalog_date": kev_meta_doc.get("catalog_version")
                or kev_meta_doc.get("date_released"),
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
            "kev_status": nvd_info.get("kev_status") or kev_status,
            "kev_catalog_date": kev_meta_doc.get("catalog_version"),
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
