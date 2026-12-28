from __future__ import annotations

import asyncio
import logging
import os
import socket
from datetime import UTC, datetime, timedelta
from typing import Any

from pymongo import ReturnDocument

from vulnforge.config import get_settings
from vulnforge.db.client import close_client, get_db
from vulnforge.db.repositories import write_audit_log
from vulnforge.scanner.runner import scan_nmap
from vulnforge.scanner.zap_client import ZapClient
from vulnforge.scope.validator import validate

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("vulnforge.scanner")

LEASE_SECONDS = 60
HEARTBEAT_SECONDS = 10
POLL_SECONDS = 2


def _now() -> datetime:
    return datetime.now(UTC)


def _worker_id() -> str:
    return f"{socket.gethostname()}:{os.getpid()}"


async def _mark_worker_lost(db: Any) -> int:
    now = _now()
    res = await db.scan_jobs.update_many(
        {"status": "running", "lease.until": {"$lt": now}},
        {
            "$set": {
                "status": "failed",
                "error": "worker_lost",
                "finished_at": now,
                "cancel_requested": False,
            }
        },
    )
    return int(getattr(res, "modified_count", 0) or 0)


async def _claim_job(db: Any, worker_id: str) -> dict[str, Any] | None:
    now = _now()
    # expired running jobs are marked failed (worker_lost), never silently retried
    doc = await db.scan_jobs.find_one_and_update(
        {"status": "queued", "cancel_requested": {"$ne": True}},
        {
            "$set": {
                "status": "running",
                "started_at": now,
                "lease": {"worker": worker_id, "until": now + timedelta(seconds=LEASE_SECONDS)},
                "error": None,
            }
        },
        sort=[("created_at", 1)],
        return_document=ReturnDocument.AFTER,
    )
    if doc is None:
        return None
    return dict(doc)


async def _heartbeat(db: Any, scan_id: str, worker_id: str, stop: asyncio.Event) -> None:
    while not stop.is_set():
        await asyncio.sleep(HEARTBEAT_SECONDS)
        if stop.is_set():
            return
        now = _now()
        await db.scan_jobs.update_one(
            {"scan_id": scan_id, "status": "running", "lease.worker": worker_id},
            {"$set": {"lease.until": now + timedelta(seconds=LEASE_SECONDS)}},
        )


async def _cancel_watcher(
    db: Any, scan_id: str, cancel_event: asyncio.Event, stop: asyncio.Event
) -> None:
    while not stop.is_set() and not cancel_event.is_set():
        await asyncio.sleep(2)
        if stop.is_set():
            return
        doc = await db.scan_jobs.find_one(
            {"scan_id": scan_id}, {"cancel_requested": 1, "status": 1}
        )
        if doc and doc.get("cancel_requested") and doc.get("status") in {"queued", "running"}:
            cancel_event.set()
            return


def _validate_target_for_scan(
    target: dict[str, Any], settings: Any
) -> tuple[bool, list[str], str, list[str]]:
    kind = str(target.get("kind", ""))
    value = str(target.get("value", ""))
    decision = validate(
        value,
        kind,
        allowed_cidrs=settings.scope_allowed_cidrs,
        deny_cidrs=settings.scope_deny_cidrs,
    )
    return decision.allowed, decision.reasons, decision.normalised, decision.addresses


async def _fail_job(
    db: Any, scan: dict[str, Any], reason: str, *, coverage_nmap: str = "failed"
) -> None:
    now = _now()
    await db.scan_jobs.update_one(
        {"_id": scan["_id"]},
        {
            "$set": {
                "status": "failed",
                "error": reason,
                "finished_at": now,
                "coverage.nmap": coverage_nmap,
            }
        },
    )


async def process_job(db: Any, scan: dict[str, Any], settings: Any, worker_id: str) -> None:
    scan_id = str(scan["scan_id"])
    stop = asyncio.Event()
    cancel_event = asyncio.Event()
    hb = asyncio.create_task(_heartbeat(db, scan_id, worker_id, stop))
    watcher = asyncio.create_task(_cancel_watcher(db, scan_id, cancel_event, stop))
    try:
        # Re-read target and re-validate (check 3) - never trust job document.
        target = await db.targets.find_one({"target_id": scan["target_id"]})
        if not target or not target.get("active", False):
            await _fail_job(db, scan, "target_missing_or_inactive")
            await write_audit_log(
                db,
                actor=worker_id,
                action="scan_job",
                target=scan_id,
                result="failure",
                details={"reason": "target_missing_or_inactive"},
            )
            return

        allowed, reasons, normalised, addresses = _validate_target_for_scan(target, settings)
        scope_check = {
            "stage": "scanner",
            "allowed": allowed,
            "reasons": reasons,
            "ts": _now(),
            "normalised": normalised,
            "addresses": addresses,
        }
        await db.scan_jobs.update_one(
            {"_id": scan["_id"]}, {"$push": {"scope_checks": scope_check}}
        )
        await write_audit_log(
            db,
            actor=worker_id,
            action="scope_decision",
            target=str(target.get("value", "")),
            result="allow" if allowed else "deny",
            details={
                "stage": "scanner",
                "scan_id": scan_id,
                "reasons": reasons,
                "normalised": normalised,
                "addresses": addresses,
            },
        )
        if not allowed:
            await _fail_job(db, scan, "scope_violation")
            return

        # only scan IP addresses (URLs use host address). kind url/ip/cidr all have addresses.
        if not addresses:
            await _fail_job(db, scan, "no_validated_addresses")
            return

        # cancellation before tool
        fresh = await db.scan_jobs.find_one({"scan_id": scan_id}, {"cancel_requested": 1})
        if fresh and fresh.get("cancel_requested"):
            await db.scan_jobs.update_one(
                {"_id": scan["_id"]},
                {
                    "$set": {
                        "status": "cancelled",
                        "finished_at": _now(),
                        "coverage.nmap": "skipped",
                    }
                },
            )
            return

        nmap_result = await scan_nmap(
            addresses, str(scan.get("profile", "quick")), cancel_event=cancel_event
        )
        # store result (bounded)
        result_doc = {
            "scan_id": scan_id,
            "kind": "nmap",
            "idx": 0,
            "created_at": _now(),
            "coverage": nmap_result.get("coverage"),
            "payload": nmap_result,
        }
        raw = str(nmap_result)
        if len(raw.encode("utf-8", errors="ignore")) > 90000:
            # should not happen; trim hosts
            nmap_result["hosts"] = nmap_result.get("hosts", [])[:50]
            result_doc["payload"] = nmap_result
        await db.scan_results.insert_one(result_doc)

        zap_result: dict[str, Any] | None = None
        if scan.get("web") and not cancel_event.is_set():
            target_url = str(
                (scan.get("target_snapshot") or {}).get("value") or normalised
            )
            client = ZapClient(str(settings.zap_base_url), str(settings.zap_api_key))
            zap_result = await client.passive_scan(target_url, cancel_event=cancel_event)
            await db.scan_results.insert_one(
                {
                    "scan_id": scan_id,
                    "kind": "zap",
                    "idx": 1,
                    "created_at": _now(),
                    "coverage": zap_result.get("coverage"),
                    "payload": zap_result,
                }
            )

        zap_coverage = zap_result.get("coverage") if zap_result else "skipped"
        coverages = [nmap_result.get("coverage"), zap_coverage]
        cancelled_any = bool(
            nmap_result.get("cancelled") or (zap_result and zap_result.get("cancelled"))
        )
        failed_any = "failed" in coverages
        if cancelled_any:
            final_status = "cancelled"
        elif failed_any:
            final_status = "failed"
        else:
            final_status = "scanned"
        zap_error = zap_result.get("error") if zap_result else None
        error = zap_error or nmap_result.get("error")
        started = scan.get("started_at") or _now()
        if isinstance(started, datetime) and started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        stats = {
            "hosts": len(nmap_result.get("hosts", [])),
            "open_ports": sum(
                1
                for h in nmap_result.get("hosts", [])
                for p in h.get("ports", [])
                if p.get("state") == "open"
            ),
            "zap_alerts": int(zap_result.get("alert_count", 0)) if zap_result else 0,
            "duration_s": round((_now() - started).total_seconds(), 2),
        }
        tool_versions = {"nmap": str(nmap_result.get("nmap_version") or "unknown")}
        if zap_result:
            tool_versions["zap"] = str(zap_result.get("version") or "unknown")
        await db.scan_jobs.update_one(
            {"_id": scan["_id"]},
            {
                "$set": {
                    "status": final_status,
                    "finished_at": _now(),
                    "error": error,
                    "coverage.nmap": nmap_result.get("coverage", "failed"),
                    "coverage.zap": zap_coverage,
                    "stats": stats,
                    "tool_versions": tool_versions,
                }
            },
        )
        await write_audit_log(
            db,
            actor=worker_id,
            action="scan_job",
            target=scan_id,
            result=final_status,
            details={
                "coverage": {"nmap": nmap_result.get("coverage"), "zap": zap_coverage},
                "open_ports": stats["open_ports"],
                "zap_alerts": stats["zap_alerts"],
            },
        )
    finally:
        stop.set()
        cancel_event.set()
        for t in (hb, watcher):
            t.cancel()
        await asyncio.gather(hb, watcher, return_exceptions=True)


async def main() -> None:
    settings = get_settings()
    db = get_db(settings)
    worker_id = _worker_id()
    lost = await _mark_worker_lost(db)
    if lost:
        logger.warning("marked %s expired running jobs as worker_lost", lost)
    logger.info("scanner worker started id=%s", worker_id)
    while True:
        try:
            job = await _claim_job(db, worker_id)
            if job is None:
                await asyncio.sleep(POLL_SECONDS)
                continue
            logger.info("claimed scan %s", job.get("scan_id"))
            await process_job(db, job, settings, worker_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("worker loop error")
            await asyncio.sleep(POLL_SECONDS)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        try:
            asyncio.run(close_client())
        except Exception:
            logger.debug("failed to close db client during shutdown", exc_info=True)
