from __future__ import annotations

import asyncio
import json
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
from vulnforge.scope.validator import Decision, validate

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("vulnforge.scanner")

LEASE_SECONDS = 60
HEARTBEAT_SECONDS = 10
POLL_SECONDS = 2
MAX_RESULT_DOC_BYTES = 90_000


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
                "lease": {"worker": None, "until": None},
            }
        },
    )
    return int(getattr(res, "modified_count", 0) or 0)


async def _claim_job(db: Any, worker_id: str) -> dict[str, Any] | None:
    now = _now()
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
        try:
            await asyncio.wait_for(stop.wait(), timeout=HEARTBEAT_SECONDS)
        except TimeoutError:
            pass
        if stop.is_set():
            return
        now = _now()
        try:
            await db.scan_jobs.update_one(
                {"scan_id": scan_id, "status": "running", "lease.worker": worker_id},
                {"$set": {"lease.until": now + timedelta(seconds=LEASE_SECONDS)}},
            )
        except Exception:  # noqa: BLE001
            logger.warning("lease heartbeat failed for %s", scan_id)


async def _worker_presence_heartbeat(db: Any, worker_id: str, stop: asyncio.Event) -> None:
    sys_col = getattr(db, "worker_status", None)
    if sys_col is None or not hasattr(sys_col, "update_one"):
        return
    while not stop.is_set():
        try:
            await sys_col.update_one(
                {"_id": "scanner_worker"},
                {
                    "$set": {
                        "worker_id": worker_id,
                        "last_seen": _now(),
                        "lease_seconds": LEASE_SECONDS,
                    }
                },
                upsert=True,
            )
        except Exception:  # noqa: BLE001
            logger.debug("scanner presence heartbeat failed", exc_info=True)
        try:
            await asyncio.wait_for(stop.wait(), timeout=5)
        except TimeoutError:
            pass


async def _cancel_watcher(
    db: Any, scan_id: str, cancel_event: asyncio.Event, stop: asyncio.Event
) -> None:
    while not stop.is_set() and not cancel_event.is_set():
        await asyncio.sleep(2)
        if stop.is_set():
            return
        try:
            doc = await db.scan_jobs.find_one(
                {"scan_id": scan_id}, {"cancel_requested": 1, "status": 1}
            )
        except Exception:  # noqa: BLE001
            logger.debug("cancel check failed for scan %s", scan_id, exc_info=True)
            continue
        if doc and doc.get("cancel_requested") and doc.get("status") in {"queued", "running"}:
            cancel_event.set()
            return


async def _record_scope_check(
    db: Any,
    *,
    scan_id: str,
    job_id: Any,
    target: dict[str, Any] | None,
    settings: Any,
    worker_id: str,
    tool: str,
    extra_error: str | None = None,
) -> tuple[bool, Decision, list[str]]:
    if target is None or not target.get("active", False):
        decision = Decision(False, "", [], ["target missing or inactive in registry"])
    else:
        decision = validate(
            target.get("value"),
            target.get("kind"),
            allowed_cidrs=settings.scope_allowed_cidrs,
            deny_cidrs=settings.scope_deny_cidrs,
        )
    addresses = decision.addresses if decision.allowed else []
    allowed = bool(decision.allowed and addresses and not extra_error)
    reasons = list(decision.reasons)
    if extra_error:
        reasons.append(extra_error)
    check = {
        "stage": "scanner",
        "tool": tool,
        "allowed": allowed,
        "reasons": reasons,
        "ts": _now(),
        "normalised": decision.normalised,
        "addresses": addresses,
    }
    filt = {"_id": job_id} if job_id is not None else {"scan_id": scan_id}
    await db.scan_jobs.update_one(filt, {"$push": {"scope_checks": check}})
    await write_audit_log(
        db,
        actor=worker_id,
        action="scope_decision",
        target=str((target or {}).get("value", "missing"))[:200],
        result="allow" if allowed else "deny",
        details={
            "stage": "scanner",
            "tool": tool,
            "scan_id": scan_id,
            "reasons": reasons,
            "normalised": decision.normalised,
            "addresses": addresses,
        },
    )
    return allowed, decision, reasons


async def _fail_job(
    db: Any,
    scan: dict[str, Any],
    reason: str,
    *,
    coverage: dict[str, str] | None = None,
) -> None:
    now = _now()
    filt = {"_id": scan["_id"]} if scan.get("_id") is not None else {"scan_id": scan["scan_id"]}
    cov = coverage or {"nmap": "skipped", "zap": "skipped"}
    await db.scan_jobs.update_one(
        filt,
        {
            "$set": {
                "status": "failed",
                "error": reason,
                "finished_at": now,
                "coverage": cov,
            }
        },
    )


def _serial_size(doc: dict[str, Any]) -> int:
    return len(json.dumps(doc, default=str, ensure_ascii=False).encode("utf-8"))


async def _store_hosts(
    db: Any, scan_id: str, coverage: str, hosts: list[dict[str, Any]], start_idx: int
) -> int:
    idx = start_idx
    for host in hosts:
        ports = [p for p in (host.get("ports") or []) if isinstance(p, dict)]
        batches: list[list[dict[str, Any]]] = []
        current: list[dict[str, Any]] = []
        base_size = _serial_size(
            {
                "scan_id": scan_id,
                "kind": "host",
                "address": host.get("address"),
                "state": host.get("state"),
                "ports": [],
            }
        )
        cur_size = base_size
        for p in ports or []:
            p_size = _serial_size(p) + 1
            if current and cur_size + p_size > MAX_RESULT_DOC_BYTES:
                batches.append(current)
                current = []
                cur_size = base_size
            current.append(p)
            cur_size += p_size
        if current or not ports:
            batches.append(current)
        for batch in batches:
            doc = {
                "scan_id": scan_id,
                "kind": "host",
                "idx": idx,
                "created_at": _now(),
                "coverage": coverage,
                "address": host.get("address"),
                "state": host.get("state"),
                "ports": batch,
            }
            if _serial_size(doc) > MAX_RESULT_DOC_BYTES:
                doc["ports"] = batch[:20]
            await db.scan_results.insert_one(doc)
            idx += 1
    return idx


async def _store_alerts(db: Any, scan_id: str, zap_result: dict[str, Any], start_idx: int) -> int:
    idx = start_idx
    coverage = str(zap_result.get("coverage") or "partial")
    for alert in zap_result.get("alerts") or []:
        if not isinstance(alert, dict):
            continue
        doc = {
            "scan_id": scan_id,
            "kind": "zap_alert",
            "idx": idx,
            "created_at": _now(),
            "coverage": coverage,
            "payload": alert,
        }
        if _serial_size(doc) > MAX_RESULT_DOC_BYTES:
            doc["payload"] = {**alert, "evidence": str(alert.get("evidence", ""))[:1000]}
        await db.scan_results.insert_one(doc)
        idx += 1
    return idx


async def process_job(db: Any, scan: dict[str, Any], settings: Any, worker_id: str) -> None:
    scan_id = str(scan["scan_id"])
    filt = {"_id": scan["_id"]} if scan.get("_id") is not None else {"scan_id": scan_id}
    stop = asyncio.Event()
    cancel_event = asyncio.Event()
    hb = asyncio.create_task(_heartbeat(db, scan_id, worker_id, stop))
    watcher = asyncio.create_task(_cancel_watcher(db, scan_id, cancel_event, stop))
    try:
        target = await db.targets.find_one({"target_id": scan["target_id"]})
        if not target or not target.get("active", False):
            allowed, _, _ = await _record_scope_check(
                db,
                scan_id=scan_id,
                job_id=scan.get("_id"),
                target=target,
                settings=settings,
                worker_id=worker_id,
                tool="nmap",
            )
            reason = "scope_violation" if target is None else "target_inactive"
            await _fail_job(db, scan, reason)
            await write_audit_log(
                db,
                actor=worker_id,
                action="scan_job",
                target=scan_id,
                result="failed",
                details={"reason": reason, "scope_allowed": allowed},
            )
            return

        ok, decision, _ = await _record_scope_check(
            db,
            scan_id=scan_id,
            job_id=scan.get("_id"),
            target=target,
            settings=settings,
            worker_id=worker_id,
            tool="nmap",
        )
        if not ok:
            await _fail_job(db, scan, "scope_violation")
            return
        addresses = decision.addresses
        if len(addresses) > int(getattr(settings, "scan_max_targets_per_scan", 32)):
            await _record_scope_check(
                db,
                scan_id=scan_id,
                job_id=scan.get("_id"),
                target=target,
                settings=settings,
                worker_id=worker_id,
                tool="nmap",
                extra_error="address count exceeds configured scan limit",
            )
            await _fail_job(db, scan, "scope_violation")
            return

        fresh = await db.scan_jobs.find_one({"scan_id": scan_id}, {"cancel_requested": 1})
        if (fresh and fresh.get("cancel_requested")) or cancel_event.is_set():
            await db.scan_jobs.update_one(
                filt,
                {
                    "$set": {
                        "status": "cancelled",
                        "finished_at": _now(),
                        "error": "cancelled",
                        "coverage": {"nmap": "skipped", "zap": "skipped"},
                    }
                },
            )
            await write_audit_log(
                db,
                actor=worker_id,
                action="scan_cancel",
                target=scan_id,
                result="cancelled",
                details={"reason": "cancelled_before_nmap"},
            )
            return

        profile = str(scan.get("profile", "quick"))
        nmap_result = await scan_nmap(addresses, profile, cancel_event=cancel_event)
        idx = await _store_hosts(
            db, scan_id, str(nmap_result.get("coverage")), nmap_result.get("hosts", []), 0
        )

        zap_wanted = bool(scan.get("web")) and str(target.get("kind")) == "url"
        zap_result: dict[str, Any] | None = None
        zap_error: str | None = None
        if zap_wanted and not cancel_event.is_set() and not nmap_result.get("cancelled"):
            target_z = await db.targets.find_one({"target_id": scan["target_id"]})
            ok_z, decision_z, _ = await _record_scope_check(
                db,
                scan_id=scan_id,
                job_id=scan.get("_id"),
                target=target_z,
                settings=settings,
                worker_id=worker_id,
                tool="zap",
            )
            if not ok_z or target_z is None or target_z.get("kind") != "url":
                await _fail_job(
                    db,
                    scan,
                    "scope_violation",
                    coverage={
                        "nmap": str(nmap_result.get("coverage") or "partial"),
                        "zap": "skipped",
                    },
                )
                await write_audit_log(
                    db,
                    actor=worker_id,
                    action="scan_job",
                    target=scan_id,
                    result="failed",
                    details={"reason": "scope_violation", "tool": "zap"},
                )
                return
            target_url = decision_z.normalised
            client = ZapClient(str(settings.zap_base_url), str(settings.zap_api_key))
            try:
                zap_result = await client.passive_scan(target_url, cancel_event=cancel_event)
            except Exception as exc:  # noqa: BLE001
                zap_result = {
                    "tool": "zap",
                    "coverage": "failed",
                    "cancelled": False,
                    "error": f"{exc.__class__.__name__}: {str(exc)[:200]}",
                    "alert_count": 0,
                    "alerts": [],
                    "version": None,
                }
            idx = await _store_alerts(db, scan_id, zap_result, idx)
            zap_error = zap_result.get("error")

        zap_coverage = (
            str(zap_result.get("coverage"))
            if zap_result
            else ("skipped" if not zap_wanted else "skipped")
        )
        nmap_coverage = str(nmap_result.get("coverage") or "failed")
        cancelled = bool(
            cancel_event.is_set()
            or nmap_result.get("cancelled")
            or (zap_result and zap_result.get("cancelled"))
        )
        final_status = "cancelled" if cancelled else "scanned"
        tool_errors: dict[str, Any] = {}
        if nmap_result.get("error"):
            tool_errors["nmap"] = str(nmap_result["error"])[:300]
        if zap_error:
            tool_errors["zap"] = str(zap_error)[:300]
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
            "closed_ports": sum(
                1
                for h in nmap_result.get("hosts", [])
                for p in h.get("ports", [])
                if p.get("state") == "closed"
            ),
            "filtered_ports": sum(
                1
                for h in nmap_result.get("hosts", [])
                for p in h.get("ports", [])
                if p.get("state") == "filtered"
            ),
            "zap_alerts": int(zap_result.get("alert_count", 0)) if zap_result else 0,
            "zap_out_of_scope_ignored": int(zap_result.get("out_of_scope_alerts_ignored", 0))
            if zap_result
            else 0,
            "duration_s": round((_now() - started).total_seconds(), 2),
        }
        tool_versions: dict[str, Any] = {"nmap": str(nmap_result.get("nmap_version") or "unknown")}
        if zap_result:
            tool_versions["zap"] = str(zap_result.get("version") or "unknown")
        await db.scan_jobs.update_one(
            filt,
            {
                "$set": {
                    "status": final_status,
                    "finished_at": _now(),
                    "cancel_requested": bool(cancelled),
                    "error": "cancelled" if cancelled else None,
                    "tool_errors": tool_errors,
                    "coverage": {"nmap": nmap_coverage, "zap": zap_coverage},
                    "stats": stats,
                    "tool_versions": tool_versions,
                    "zap_meta": {k: v for k, v in (zap_result or {}).items() if k != "alerts"},
                    "lease": {"worker": worker_id, "until": None},
                }
            },
        )
        await write_audit_log(
            db,
            actor=worker_id,
            action="scan_cancel" if cancelled else "scan_finish",
            target=scan_id,
            result=final_status,
            details={
                "coverage": {"nmap": nmap_coverage, "zap": zap_coverage},
                "open_ports": stats["open_ports"],
                "zap_alerts": stats["zap_alerts"],
                "tool_errors": tool_errors,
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
    last_sweep = datetime.now(UTC)
    presence_stop = asyncio.Event()
    presence_task = asyncio.create_task(_worker_presence_heartbeat(db, worker_id, presence_stop))
    try:
        while True:
            try:
                now = datetime.now(UTC)
                if (now - last_sweep).total_seconds() >= 15:
                    await _mark_worker_lost(db)
                    last_sweep = now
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
    finally:
        presence_stop.set()
        presence_task.cancel()
        await asyncio.gather(presence_task, return_exceptions=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    finally:
        try:
            asyncio.run(close_client())
        except Exception:
            logger.debug("failed to close db client during shutdown", exc_info=True)
