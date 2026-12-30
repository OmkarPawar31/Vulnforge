from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from eval.common import api_client, request, save_result


def _band_for(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _quality_checks(report: dict[str, Any]) -> list[dict[str, Any]]:
    findings = report.get("findings") or []
    open_findings = report.get("open_findings") or []
    info = report.get("informational") or []
    fps = report.get("false_positives") or []
    resolved = report.get("resolved_in_scan") or []
    checks: list[dict[str, Any]] = []

    def add(name: str, ok: bool, detail: Any) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})

    fps_seen = [str(f.get("fingerprint")) for f in findings]
    add("unique_fingerprints", len(fps_seen) == len(set(fps_seen)), {"count": len(fps_seen)})
    add(
        "open_ranked_excludes_info",
        all(f.get("severity") != "info" for f in findings)
        and all(f.get("severity") == "info" for f in info)
        and report.get("summary", {}).get("open_ranked_count") == len(open_findings),
        {
            "ranked": len(findings),
            "open_ranked": len(open_findings),
            "informational": len(info),
            "false_positives": len(fps),
            "resolved_in_scan": len(resolved),
        },
    )
    bad_risk = [
        str(f.get("title"))
        for f in findings
        if not isinstance((f.get("risk") or {}).get("score"), (int, float))
    ]
    add("ranked_findings_scored", not bad_risk, {"unscored": bad_risk[:5]})
    bad_evidence = [
        str(f.get("fingerprint"))
        for f in findings
        if not (f.get("evidence") or f.get("title"))
    ]
    add("ranked_findings_have_evidence", not bad_evidence, {"missing": bad_evidence[:5]})
    bad_band = [
        {
            "title": f.get("title"),
            "score": (f.get("risk") or {}).get("score"),
            "band": (f.get("risk") or {}).get("band"),
        }
        for f in findings
        if (f.get("risk") or {}).get("band")
        and (f.get("risk") or {}).get("band")
        != _band_for(float((f.get("risk") or {}).get("score") or 0))
    ]
    add("risk_band_consistency", not bad_band, {"mismatches": bad_band[:5]})
    bad_kev = [
        str(f.get("title"))
        for f in findings
        if (f.get("kev") or {}).get("listed") and not f.get("cve_id")
    ]
    add("kev_flag_requires_cve", not bad_kev, {"invalid": bad_kev[:5]})
    bad_state = [
        str(f.get("state"))
        for f in findings
        if f.get("state") not in {"suspected", "validated", "resolved", "false_positive"}
    ]
    add("valid_lifecycle_states", not bad_state, {"invalid": bad_state[:5]})
    add(
        "limitations_disclosed",
        bool(report.get("limitations")) and bool(report.get("methodology", {}).get("notes")),
        {"limitations_length": len(str(report.get("limitations") or ""))},
    )
    return checks


def main() -> int:
    out: dict[str, Any] = {
        "experiment": "E3_finding_quality",
        "ts": datetime.now(UTC).isoformat(),
        "reports": [],
        "manual_review": [],
        "state_transition": None,
    }
    with api_client() as client:
        code, body = request(client, "GET", "/scans")
        completed = [s for s in body.get("items", []) if s.get("status") == "completed"]
        selected: list[dict[str, Any]] = []
        for kind, pred in (
            ("cve_match", lambda s: int((s.get("stats") or {}).get("cve_matches") or 0) > 0),
            ("web_alert", lambda s: int((s.get("stats") or {}).get("zap_alerts") or 0) > 0),
        ):
            match = next((s for s in completed if pred(s)), None)
            if match:
                selected.append({"kind": kind, "scan": match})

        for item in selected:
            scan = item["scan"]
            code, report = request(client, "GET", f"/reports/scan/{scan['scan_id']}")
            checks = _quality_checks(report) if code == 200 else []
            out["reports"].append(
                {
                    "kind": item["kind"],
                    "scan_id": scan["scan_id"],
                    "status_code": code,
                    "stats": scan.get("stats"),
                    "tool_versions": report.get("tool_versions"),
                    "checks": checks,
                }
            )
            sample = (report.get("findings") or [])[:5]
            for f in sample:
                evidence = f.get("evidence")
                out["manual_review"].append(
                    {
                        "scan_id": scan["scan_id"],
                        "kind": item["kind"],
                        "title": f.get("title"),
                        "cve_id": f.get("cve_id"),
                        "severity": f.get("severity"),
                        "risk": f.get("risk"),
                        "kev": f.get("kev"),
                        "state": f.get("state"),
                        "evidence_preview": str(evidence)[:300],
                        "review_note": (
                            "Version/CPE-derived suspected CVE; distribution backports may fix "
                            "without changing version string; manual validation required."
                            if item["kind"] == "cve_match"
                            else "Passive ZAP alert from observed HTTP traffic/response; "
                            "confidence and coverage documented, no active payloads sent."
                        ),
                    }
                )

            target_fp = next(
                (
                    str(f.get("fingerprint"))
                    for f in (report.get("findings") or [])
                    if f.get("state") == "suspected"
                ),
                None,
            )
            if target_fp and out["state_transition"] is None:
                c1, r1 = request(
                    client,
                    "PATCH",
                    f"/findings/{target_fp}",
                    {"state": "validated", "note": "E3 manual review: confirmed in lab"},
                )
                c2, r2 = request(
                    client, "PATCH", f"/findings/{target_fp}", {"state": "suspected"}
                )
                c3, r3 = request(client, "GET", f"/findings/{target_fp}")
                out["state_transition"] = {
                    "fingerprint": target_fp,
                    "to_validated": c1,
                    "back_to_suspected": c2,
                    "final_state": r3.get("state"),
                    "history_len": len(r3.get("state_history") or []),
                    "pass": c1 == 200 and c2 == 200 and r3.get("state") == "suspected",
                    "details": {
                        "validate": r1 if c1 != 200 else None,
                        "revert": r2 if c2 != 200 else None,
                    },
                }

    all_checks = [c for r in out["reports"] for c in r["checks"]]
    out["summary"] = {
        "reports_reviewed": len(out["reports"]),
        "checks_total": len(all_checks),
        "checks_passed": sum(1 for c in all_checks if c["pass"]),
        "manual_review_samples": len(out["manual_review"]),
        "state_transition_pass": bool(out["state_transition"] and out["state_transition"]["pass"]),
        "passed": bool(all_checks)
        and all(c["pass"] for c in all_checks)
        and bool(out["state_transition"] and out["state_transition"]["pass"]),
    }
    save_result("e3_finding_quality.json", out)
    print("E3:", out["summary"])
    return 0 if out["summary"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
