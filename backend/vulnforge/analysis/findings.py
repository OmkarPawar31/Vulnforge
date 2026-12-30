from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from vulnforge.analysis.fingerprint import (
    clean_text,
    cve_fingerprint,
    normalise_path,
    path_only,
    redact,
    web_fingerprint,
)
from vulnforge.analysis.kev import kev_index
from vulnforge.analysis.nvd import cached_cves, cpe22_to_23
from vulnforge.analysis.retest import can_resolve
from vulnforge.analysis.risk import compute_risk
from vulnforge.config import Settings

MAX_CVES_PER_SERVICE = 50
MAX_EVIDENCE = 2000
MAX_REFERENCES = 5
RISK_LABELS = {0: "info", 1: "low", 2: "medium", 3: "high"}
RISK_CODES = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 3}


def _cvss_severity(score: float | None) -> str:
    if score is None:
        return "low"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _alert_severity(alert: dict[str, Any]) -> str:
    for key in ("riskcode", "riskCode"):
        if key in alert:
            try:
                return RISK_LABELS.get(int(str(alert[key])), "info")
            except ValueError:
                pass
    for key in ("risk", "riskdesc"):
        val = clean_text(alert.get(key), 40).lower()
        for name in ("high", "medium", "low", "informational", "info"):
            if name in val:
                return "info" if name == "informational" else name
    return "info"


def _first_cpe(port: dict[str, Any]) -> str | None:
    cpes = port.get("cpe") or []
    if isinstance(cpes, str):
        cpes = [cpes]
    for c in cpes:
        if cpe22_to_23(c):
            return str(c)
    return None


async def build_cve_candidates(
    db: Any,
    target_id: str,
    nmap_result: dict[str, Any],
    settings: Settings,
    *,
    kev_info: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    unassessed: list[dict[str, Any]] = []
    truncation: list[dict[str, Any]] = []
    nvd_status = "skipped"
    nvd_fetched_at: datetime | None = None
    if kev_info is not None:
        kev_status = str(kev_info.get("status") or "skipped")
        kev_meta_doc = kev_info.get("meta") or {}
    else:
        meta_doc = await db.kev.find_one({"_id": "meta"}) or {}
        kev_meta_doc = meta_doc
        kev_status = "ok" if meta_doc.get("fetched_at") else "skipped"
    kev_by_cve = await kev_index(db)

    for host in nmap_result.get("hosts", []) or []:
        if not isinstance(host, dict):
            continue
        address = clean_text(host.get("address"), 64)
        for port in host.get("ports", []) or []:
            if not isinstance(port, dict) or port.get("state") != "open":
                continue
            pnum = int(port.get("port") or 0)
            proto = clean_text(port.get("proto") or "tcp", 10).lower()
            service = clean_text(port.get("service"), 100)
            product = clean_text(port.get("product"), 200)
            version = clean_text(port.get("version"), 100)
            banner = redact(port.get("banner"), 200)
            base_info = {
                "address": address,
                "port": pnum,
                "proto": proto,
                "service": service,
                "product": product,
                "version": version,
                "banner": banner,
            }
            cpe_raw = _first_cpe(port)
            if not (product and version and cpe_raw):
                unassessed.append({**base_info, "reason": "missing product, version or usable CPE"})
                continue
            cpe23 = cpe22_to_23(cpe_raw)
            if not cpe23:
                unassessed.append({**base_info, "reason": "invalid CPE"})
                continue
            cves, status, fetched_at = await cached_cves(db, cpe23, settings)
            if status == "ok":
                if nvd_status != "unavailable":
                    nvd_status = "ok"
                if fetched_at and (not nvd_fetched_at or fetched_at > nvd_fetched_at):
                    nvd_fetched_at = fetched_at
            else:
                nvd_status = "unavailable"
            if not cves:
                unassessed.append(
                    {
                        **base_info,
                        "reason": f"no NVD CVE data ({status})",
                        "cpe": cpe23,
                    }
                )
                continue
            ranked_cves = sorted(
                cves,
                key=lambda c: float((c.get("cvss") or {}).get("score") or 0.0),
                reverse=True,
            )
            if len(ranked_cves) > MAX_CVES_PER_SERVICE:
                truncation.append(
                    {
                        "address": address,
                        "port": pnum,
                        "proto": proto,
                        "cpe": cpe23,
                        "nvd_total": len(ranked_cves),
                        "kept": MAX_CVES_PER_SERVICE,
                        "omitted": len(ranked_cves) - MAX_CVES_PER_SERVICE,
                    }
                )
            for cve in ranked_cves[:MAX_CVES_PER_SERVICE]:
                cve_id = clean_text(cve.get("cve_id"), 40)
                kev_doc = kev_by_cve.get(cve_id)
                listed = kev_doc is not None
                cvss = cve.get("cvss") or {}
                refs = [clean_text(u, 500) for u in cve.get("references", [])[:MAX_REFERENCES]]
                remediation = (
                    "Apply the vendor fix or upgrade; verify whether your "
                    "distribution backported the fix."
                )
                if kev_doc is not None and kev_doc.get("required_action"):
                    remediation += " CISA KEV: " + clean_text(kev_doc["required_action"], 600)
                evidence = redact(
                    {
                        "address": address,
                        "port": pnum,
                        "proto": proto,
                        "service": service,
                        "product": product,
                        "version": version,
                        "cpe23": cpe23,
                        "banner": banner,
                        "cvss_vector": cvss.get("vector"),
                        "description": clean_text(cve.get("description"), 300),
                        "published": cve.get("published"),
                    },
                    MAX_EVIDENCE,
                )
                candidates.append(
                    {
                        "fingerprint": cve_fingerprint(target_id, address, pnum, proto, cve_id),
                        "kind": "cve_match",
                        "source": "nvd",
                        "title": clean_text(
                            f"{cve_id}: {product} {version} ({service} {pnum}/{proto})",
                            250,
                        ),
                        "severity": _cvss_severity(cvss.get("score")),
                        "state": "suspected",
                        "cvss": cvss,
                        "cve_id": cve_id,
                        "cwe": cve.get("cwe"),
                        "kev": {
                            "listed": listed,
                            "date_added": kev_doc.get("date_added")
                            if kev_doc is not None
                            else None,
                            "required_action": kev_doc.get("required_action")
                            if kev_doc is not None
                            else None,
                        },
                        "port": pnum,
                        "proto": proto,
                        "address": address,
                        "url_path": None,
                        "method": None,
                        "parameter": None,
                        "plugin_id": None,
                        "tool_confidence": None,
                        "evidence": evidence,
                        "remediation": remediation,
                        "references": refs,
                    }
                )
    return (
        candidates,
        unassessed,
        {
            "nvd_status": nvd_status,
            "nvd_fetched_at": nvd_fetched_at,
            "kev_status": kev_status,
            "kev_catalog_date": kev_meta_doc.get("catalog_version")
            or kev_meta_doc.get("date_released"),
            "cve_count": len(candidates),
            "cve_truncation": truncation,
        },
    )


def build_web_candidates(zap_result: dict[str, Any], target_id: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for alert in (zap_result or {}).get("alerts", []) or []:
        if not isinstance(alert, dict):
            continue
        plugin_id = clean_text(alert.get("pluginId"), 80) or "unknown"
        method = clean_text(alert.get("method"), 20).upper() or "GET"
        url = clean_text(alert.get("url"), 500)
        parameter = clean_text(alert.get("param"), 200)
        severity = _alert_severity(alert)
        cwe_val = alert.get("cweid") if alert.get("cweid") is not None else alert.get("cwe")
        cwe: str | None = clean_text(cwe_val, 40) if cwe_val is not None else None
        cwe = cwe or None
        if cwe and not cwe.startswith("CWE-"):
            cwe = f"CWE-{cwe}"
        confidence = clean_text(alert.get("confidence"), 20) or "Medium"
        refs_raw = alert.get("references") or alert.get("reference") or ""
        if isinstance(refs_raw, str):
            refs = [clean_text(refs_raw, 500)] if clean_text(refs_raw, 500) else []
        elif isinstance(refs_raw, list):
            refs = [clean_text(r, 500) for r in refs_raw[:MAX_REFERENCES] if clean_text(r, 500)]
        else:
            refs = []
        evidence = redact(
            {
                "evidence": clean_text(alert.get("evidence"), MAX_EVIDENCE),
                "description": clean_text(alert.get("desc"), 1000),
                "solution": clean_text(alert.get("solution"), 1000),
                "url": url,
                "param": parameter,
            },
            MAX_EVIDENCE,
        )
        candidates.append(
            {
                "fingerprint": web_fingerprint(target_id, plugin_id, method, url, parameter),
                "kind": "web_alert",
                "source": "zap",
                "title": clean_text(alert.get("alert") or alert.get("name"), 200) or "ZAP alert",
                "severity": severity,
                "state": "suspected",
                "cvss": None,
                "cve_id": None,
                "cwe": cwe,
                "kev": {"listed": False},
                "port": None,
                "proto": None,
                "address": normalise_path(url),
                "url_path": path_only(url),
                "method": method,
                "parameter": parameter,
                "plugin_id": plugin_id,
                "tool_confidence": confidence,
                "evidence": evidence,
                "remediation": clean_text(alert.get("solution"), 1000),
                "references": refs[:MAX_REFERENCES],
            }
        )
    return candidates


def merge_findings(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for f in candidates:
        fp = str(f["fingerprint"])
        if fp in merged:
            prev = merged[fp]
            if RISK_CODES.get(f["severity"], 0) > RISK_CODES.get(prev["severity"], 0):
                prev["severity"] = f["severity"]
            prev["evidence"] = redact(
                str(prev["evidence"])[:900] + "\n" + str(f["evidence"])[:900],
                MAX_EVIDENCE,
            )
            continue
        merged[fp] = dict(f)
    return list(merged.values())


async def persist_findings(
    db: Any,
    *,
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    criticality: str = "medium",
) -> dict[str, Any]:
    now = datetime.now(UTC)
    scan_id = str(scan["scan_id"])
    target_id = str(scan["target_id"])
    by_name = "system"
    seen: set[str] = set()
    resolved = 0
    for f in findings:
        fp = str(f["fingerprint"])
        seen.add(fp)
        existing = await db.findings.find_one({"target_id": target_id, "fingerprint": fp})
        history_raw = (existing or {}).get("state_history")
        history: list[dict[str, Any]] = (
            [dict(h) for h in history_raw if isinstance(h, dict)]
            if isinstance(history_raw, list)
            else []
        )
        same_scan_seen = bool(
            existing
            and existing.get("last_seen_scan") == scan_id
            and existing.get("state") != "resolved"
        )
        if not existing:
            state = "suspected"
            first_seen_scan = scan_id
            first_seen_profile = str(scan.get("profile") or "quick")
            history.append(
                {
                    "state": state,
                    "by": by_name,
                    "ts": now,
                    "note": "first_seen",
                    "scan_id": scan_id,
                }
            )
        elif existing.get("state") == "resolved":
            state = "suspected"
            first_seen_scan = str(existing.get("first_seen_scan") or scan_id)
            first_seen_profile = str(
                existing.get("first_seen_profile") or scan.get("profile") or "quick"
            )
            history.append(
                {
                    "state": state,
                    "by": by_name,
                    "ts": now,
                    "note": "regression",
                    "scan_id": scan_id,
                }
            )
        else:
            state = str(existing.get("state", "suspected"))
            first_seen_scan = str(existing.get("first_seen_scan") or scan_id)
            first_seen_profile = str(
                existing.get("first_seen_profile") or scan.get("profile") or "quick"
            )
        risk = compute_risk(
            kind=str(f["kind"]),
            severity=str(f["severity"]),
            state=state,
            criticality=criticality,
            cvss_score=(f.get("cvss") or {}).get("score") if f.get("cvss") else None,
            kev_listed=bool((f.get("kev") or {}).get("listed")),
            tool_confidence=f.get("tool_confidence"),
        )
        from_active = (bool(existing.get("from_active_scan")) if existing else False) or (
            bool(scan.get("active_web")) and f["kind"] == "web_alert"
        )
        doc = {
            "finding_id": (existing or {}).get("finding_id") or "fnd_" + fp.split("_", 1)[-1],
            "target_id": target_id,
            "fingerprint": fp,
            "kind": f["kind"],
            "source": f["source"],
            "title": f["title"],
            "severity": f["severity"],
            "cvss": f.get("cvss"),
            "cve_id": f.get("cve_id"),
            "cwe": f.get("cwe"),
            "kev": f.get("kev", {"listed": False}),
            "port": f.get("port"),
            "proto": f.get("proto"),
            "address": f.get("address"),
            "url_path": f.get("url_path"),
            "method": f.get("method"),
            "parameter": f.get("parameter"),
            "plugin_id": f.get("plugin_id"),
            "tool_confidence": f.get("tool_confidence"),
            "evidence": f.get("evidence"),
            "remediation": f.get("remediation"),
            "references": f.get("references", []),
            "state": state,
            "state_history": history if same_scan_seen else history[-100:],
            "first_seen_scan": first_seen_scan,
            "first_seen_profile": first_seen_profile,
            "from_active_scan": from_active,
            "last_seen_scan": scan_id,
            "last_scan_id": scan_id,
            "risk": risk,
            "first_seen": (existing or {}).get("first_seen", now),
            "last_seen": now,
        }
        await db.findings.update_one(
            {"target_id": target_id, "fingerprint": fp},
            {"$set": doc},
            upsert=True,
        )
        await db.scan_findings.update_one(
            {"scan_id": scan_id, "fingerprint": fp},
            {
                "$set": {
                    "scan_id": scan_id,
                    "target_id": target_id,
                    "fingerprint": fp,
                    "kind": f["kind"],
                    "title": f["title"],
                    "severity": f["severity"],
                    "risk_score": risk.get("score"),
                    "state_at_scan": state,
                    "cve_id": f.get("cve_id"),
                    "kev_listed": bool((f.get("kev") or {}).get("listed")),
                    "from_active_scan": from_active,
                    "first_seen_scan": first_seen_scan,
                }
            },
            upsert=True,
        )

    completed_now = bool(scan.get("_analysis_completed")) or scan.get("status") == "completed"
    not_comparable: list[dict[str, Any]] = []
    for_scan = {**scan, "status": "completed"} if completed_now else dict(scan)

    async for existing in db.findings.find({"target_id": target_id}, {"_id": 0}):
        fp = str(existing["fingerprint"])
        if fp in seen or existing.get("state") not in {"suspected", "validated"}:
            continue
        first_scan = None
        if existing.get("first_seen_scan"):
            first_scan = await db.scan_jobs.find_one(
                {"scan_id": existing["first_seen_scan"]}, {"_id": 0}
            )
        if not first_scan and existing.get("first_seen_profile"):
            first_scan = {"profile": existing["first_seen_profile"]}
        ok, reason = can_resolve(existing, for_scan, first_scan)
        if ok:
            history_raw = existing.get("state_history")
            history = (
                [dict(h) for h in history_raw if isinstance(h, dict)]
                if isinstance(history_raw, list)
                else []
            )
            history.append(
                {
                    "state": "resolved",
                    "by": by_name,
                    "ts": now,
                    "note": "resolved",
                    "scan_id": scan_id,
                }
            )
            await db.findings.update_one(
                {"target_id": target_id, "fingerprint": fp},
                {
                    "$set": {
                        "state": "resolved",
                        "state_history": history[-100:],
                        "last_seen": now,
                        "risk": {"score": None, "band": "none", "factors": []},
                    }
                },
            )
            resolved += 1
        else:
            not_comparable.append({"fingerprint": fp, "reason": reason})

    info_count = sum(1 for f in findings if f["severity"] == "info")
    return {
        "findings": len(findings),
        "info_findings": info_count,
        "ranked_findings": len(findings) - info_count,
        "cve_matches": sum(1 for f in findings if f["kind"] == "cve_match"),
        "web_alerts": sum(1 for f in findings if f["kind"] == "web_alert"),
        "kev_matches": sum(1 for f in findings if (f.get("kev") or {}).get("listed")),
        "resolved": resolved,
        "not_comparable": not_comparable,
    }
