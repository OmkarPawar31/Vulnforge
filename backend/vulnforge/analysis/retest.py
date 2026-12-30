from __future__ import annotations

from typing import Any

PROFILE_RANK = {"quick": 1, "standard": 2}


def profile_at_least(as_profile: str, required_profile: str) -> bool:
    return PROFILE_RANK.get(str(as_profile), 0) >= PROFILE_RANK.get(str(required_profile), 0)


def can_resolve(
    finding: dict[str, Any],
    scan_b: dict[str, Any],
    first_scan: dict[str, Any] | None,
) -> tuple[bool, str | None]:
    if scan_b.get("status") != "completed" or scan_b.get("cancel_requested"):
        return (
            False,
            f"comparison scan status is {scan_b.get('status')} (not completed)",
        )
    coverage = scan_b.get("coverage") or {}
    kind = finding.get("kind")
    if kind == "cve_match":
        if coverage.get("nmap") != "complete":
            return False, "nmap coverage is not complete"
        if scan_b.get("nvd_status") == "unavailable":
            return False, "NVD status is unavailable; cannot confirm CVE absence"
    elif kind == "web_alert":
        if coverage.get("zap") != "complete":
            return False, "zap coverage is not complete"
        if finding.get("from_active_scan") and not scan_b.get("active_web"):
            return (
                False,
                "finding first seen by active scan requires an active rescan",
            )
    if first_scan and not profile_at_least(
        str(scan_b.get("profile", "quick")), str(first_scan.get("profile", "quick"))
    ):
        return (
            False,
            "comparison scan profile is less thorough than first-seen scan",
        )
    return True, None


async def compare_scans(db: Any, a_id: str, b_id: str) -> dict[str, Any]:
    scan_a = await db.scan_jobs.find_one({"scan_id": a_id}, {"_id": 0})
    scan_b = await db.scan_jobs.find_one({"scan_id": b_id}, {"_id": 0})
    if not scan_a or not scan_b:
        return {"error": "scan_not_found", "items": [], "counts": {}}

    async def _map(scan_id: str) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        async for row in db.scan_findings.find({"scan_id": scan_id}, {"_id": 0}):
            out[str(row["fingerprint"])] = dict(row)
        return out

    map_a = await _map(a_id)
    map_b = await _map(b_id)
    categories: dict[str, list[dict[str, Any]]] = {
        "new": [],
        "unchanged": [],
        "resolved": [],
        "changed": [],
        "not_comparable": [],
    }
    b_completed = bool(scan_b.get("status") == "completed" and not scan_b.get("cancel_requested"))
    for fp, row_b in sorted(map_b.items()):
        if fp not in map_a:
            if b_completed:
                categories["new"].append({"fingerprint": fp, "finding": row_b})
            else:
                categories["not_comparable"].append(
                    {
                        "fingerprint": fp,
                        "finding": row_b,
                        "reason": f"scan B status is {scan_b.get('status')} (not completed)",
                    }
                )
            continue
        row_a = map_a[fp]
        if not b_completed:
            categories["not_comparable"].append(
                {
                    "fingerprint": fp,
                    "finding": row_a,
                    "after": row_b,
                    "reason": f"scan B status is {scan_b.get('status')} (not completed)",
                }
            )
            continue
        if row_a.get("severity") != row_b.get("severity") or row_a.get("risk_score") != row_b.get(
            "risk_score"
        ):
            categories["changed"].append({"fingerprint": fp, "before": row_a, "after": row_b})
        else:
            categories["unchanged"].append({"fingerprint": fp, "finding": row_b})

    for fp, row_a in sorted(map_a.items()):
        if fp in map_b:
            continue
        first_scan = None
        if row_a.get("first_seen_scan"):
            first_scan = await db.scan_jobs.find_one(
                {"scan_id": row_a["first_seen_scan"]}, {"_id": 0}
            )
        ok, reason = can_resolve(row_a, dict(scan_b), first_scan)
        if ok:
            categories["resolved"].append({"fingerprint": fp, "finding": row_a})
        else:
            categories["not_comparable"].append(
                {"fingerprint": fp, "finding": row_a, "reason": reason}
            )
    not_comparable_reasons = sorted(
        {str(item["reason"]) for item in categories["not_comparable"] if item.get("reason")}
    )
    comparable = b_completed and not not_comparable_reasons
    return {
        "scan_a": a_id,
        "scan_b": b_id,
        "status_a": scan_a.get("status"),
        "status_b": scan_b.get("status"),
        "comparable": comparable,
        "not_comparable_reasons": not_comparable_reasons,
        "counts": {k: len(v) for k, v in categories.items()},
        "items": categories,
    }
