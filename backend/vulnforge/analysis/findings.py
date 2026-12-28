from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from vulnforge.analysis.fingerprint import clean_text, cve_fingerprint, normalise_path, redact, web_fingerprint
from vulnforge.analysis.kev import kev_lookup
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
    db: Any, target_id: str, nmap_result: dict[str, Any], settings: Settings
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    unassessed: list[dict[str, Any]] = []
    nvd_status = "skipped"
    nvd_fetched_at: datetime | None = None
    kev_status = "skipped"
    kev_meta: dict[str, Any] = {}
    cve_count = 0

    for host in nmap_result.get("hosts", []):
        address = clean_text(host.get("address"), 64)
        for port in host.get("ports", []):
            if port.get("state") != "open":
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
                nvd_status = "ok" if nvd_status != "unavailable" else nvd_status
                if fetched_at and (not nvd_fetched_at or fetched_at > nvd_fetched_at):
                    nvd_fetched_at = fetched_at
            else:
                nvd_status = "unavailable"
            if not cves:
                unassessed.append({**base_info, "reason": f"no NVD CVE data ({status})", "cpe": cpe23})
                continue
            cves = sorted(
                cves, key=lambda c: float(c.get("cvss", {}).get("score") or 0.0), reverse=True
            )[:MAX_CVES_PER_SERVICE]
            for cve in cves:
                cve_id = clean_text(cve.get("cve_id"), 40)
                kev_doc = await kev_lookup(db, cve_id)
                kev_status = "ok" if kev_doc else ("ok" if kev_status == "ok" else kev_status)
                listed = bool(kev_doc)
                if listed:
                    kev_meta = kev_doc
                cvss = cve.get("cvss") or {}
                refs = [clean_text(u, 500) for u in cve.get("references", [])[:MAX_REFERENCES]]
                remediation = "Apply the vendor fix or upgrade; verify whether your distribution backported the fix."
                if listed and kev_doc.get("required_action"):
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
                        "title": f"{cve_id}: {product} {version} ({service} {pnum}/{proto})",
                        "severity": _cvss_severity(cvss.get("score")),
                        "state": "suspected",
                        "cvss": cvss,
                        "cve_id": cve_id,
                        "cwe": cve.get("cwe"),
                        "kev": {
                            "listed": listed,
                            "date_added": kev_doc.get("date_added") if listed else None,
                            "required_action": kev_doc.get("required_action") if listed else None,
                        },
                        "port": pnum,
                        "proto": proto,
                        "address": address,
                        "url_path": None,
                        "method": None,
                        "parameter": None,
                        "tool_confidence": None,
                        "evidence": evidence,
                        "remediation": remediation,
                        "references": refs,
                    }
                )
                cve_count += 1
    if not cve_count and nvd_status == "skipped":
        nvd_status = "skipped"
    return candidates, unassessed, {
        "nvd_status": nvd_status,
        "nvd_fetched_at": nvd_fetched_at,
        "kev_status": kev_status,
        "cve_count": cve_count,
    }


def build_web_candidates(zap_result: dict[str, Any], target_id: str) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for alert in zap_result.get("alerts", []):
        if not isinstance(alert, dict):
            continue
        plugin_id = clean_text(alert.get("pluginId"), 80) or "unknown"
        method = clean_text(alert.get("method"), 20).upper() or "GET"
        url = clean_text(alert.get("url"), 500)
        parameter = clean_text(alert.get("param"), 200)
        severity = _alert_severity(alert)
        try:
            cwe = clean_text(alert.get("cweid") or alert.get("cwe"), 40) or None
        except TypeError:
            cwe = None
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
                "instances": alert.get("instances", [])[:10],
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
                "url_path": normalise_path(url),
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
            prev["evidence"] = clean_text(
                str(prev["evidence"])[:1000] + "\n" + str(f["evidence"])[:1000], MAX_EVIDENCE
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
        history = list((existing or {}).get("state_history", []))
        if not existing:
            state = "suspected"
            first_seen_scan = scan_id
            history.append(
                {"state": state, "by": by_name, "ts": now, "note": "first_seen", "scan_id": scan_id}
            )
        elif existing.get("state") == "resolved":
            state = "suspected"
            first_seen_scan = existing.get("first_seen_scan") or scan_id
            history.append(
                {"state": state, "by": by_name, "ts": now, "note": "regression", "scan_id": scan_id}
            )
        else:
            state = str(existing.get("state", "suspected"))
            first_seen_scan = existing.get("first_seen_scan") or scan_id
        risk = compute_risk(
            kind=str(f["kind"]),
            severity=str(f["severity"]),
            state=state,
            criticality=criticality,
            cvss_score=(f.get("cvss") or {}).get("score") if f.get("cvss") else None,
            kev_listed=bool((f.get("kev") or {}).get("listed")),
            tool_confidence=f.get("tool_confidence"),
        )
        doc = {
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
            "tool_confidence": f.get("tool_confidence"),
            "evidence": f.get("evidence"),
            "remediation": f.get("remediation"),
            "references": f.get("references", []),
            "state": state,
            "state_history": history[-50:],
            "first_seen_scan": first_seen_scan,
            "last_seen_scan": scan_id,
            "last_scan_id": scan_id,
            "risk": risk,
            "first_seen": (existing or {}).get("first_seen", now),
            "last_seen": now,
        }
        await db.findings.update_one(
            {"target_id": target_id, "fingerprint": fp},
            {"$set": doc, "$setOnInsert": {"finding_id": "fnd_" + fp.split("_", 1)[-1]}},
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
                    "from_active_scan": bool(scan.get("active_web")) if f["kind"] == "web_alert" else False,
                    "first_seen_scan": first_seen_scan,
                }
            },
            upsert=True,
        )

    not_comparable: list[dict[str, Any]] = []
    async for existing in db.findings.find({"target_id": target_id}, {"_id": 0}):
        fp = str(existing["fingerprint"])
        if fp in seen or existing.get("state") not in {"suspected", "validated"}:
            continue
        first_scan = None
        if existing.get("first_seen_scan"):
            first_scan = await db.scan_jobs.find_one(
                {"scan_id": existing["first_seen_scan"]}, {"_id": 0}
            )
        ok, reason = can_resolve(existing, dict(scan), first_scan)
        if ok:
            history = list(existing.get("state_history", []))
            history.append(
                {"state": "resolved", "by": by_name, "ts": now, "note": "resolved", "scan_id": scan_id}
            )
            await db.findings.update_one(
                {"target_id": target_id, "fingerprint": fp},
                {
                    "$set": {
                        "state": "resolved",
                        "state_history": history[-50:],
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
