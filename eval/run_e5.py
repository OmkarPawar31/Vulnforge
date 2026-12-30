from __future__ import annotations

import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from eval.common import api_client, request, save_result  # noqa: E402
from tests.conftest import FakeDB  # noqa: E402
from vulnforge.analysis.retest import compare_scans  # noqa: E402


def _job(scan_id: str, **overrides: Any) -> dict[str, Any]:
    job: dict[str, Any] = {
        "scan_id": scan_id,
        "target_id": "t1",
        "status": "completed",
        "profile": "quick",
        "coverage": {"nmap": "complete", "zap": "complete"},
    }
    job.update(overrides)
    return job


def _finding(scan_id: str, fp: str, **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "scan_id": scan_id,
        "target_id": "t1",
        "fingerprint": fp,
        "kind": "web_alert",
        "title": fp,
        "severity": "low",
        "risk_score": 25,
        "first_seen_scan": scan_id,
    }
    row.update(overrides)
    return row


def _scenario(
    name: str,
    jobs: list[dict[str, Any]],
    rows: list[dict[str, Any]],
    expected: dict[str, Any],
) -> dict[str, Any]:
    db = FakeDB()
    db.scan_jobs.docs.extend(jobs)
    db.scan_findings.docs.extend(rows)
    result = asyncio.run(compare_scans(db, "s1", "s2"))
    checks = {k: result.get("counts", {}).get(k) == v for k, v in expected.items()}
    if "comparable" in expected:
        checks["comparable"] = result.get("comparable") == expected["comparable"]
    if "reasons" in expected:
        checks["reasons"] = any(
            expected["reasons"] in reason for reason in result.get("not_comparable_reasons", [])
        )
    return {
        "scenario": name,
        "expected": expected,
        "counts": result.get("counts"),
        "comparable": result.get("comparable"),
        "not_comparable_reasons": result.get("not_comparable_reasons"),
        "checks": checks,
        "pass": all(checks.values()),
    }


def main() -> int:
    out: dict[str, Any] = {
        "experiment": "E5_retest_correctness",
        "ts": datetime.now(UTC).isoformat(),
        "scenarios": [
            _scenario(
                "1_new_finding",
                [_job("s1"), _job("s2")],
                [_finding("s2", "fp_new", severity="medium", risk_score=50)],
                {"new": 1, "unchanged": 0, "comparable": True},
            ),
            _scenario(
                "2_unchanged_finding",
                [_job("s1"), _job("s2")],
                [_finding("s1", "fp_same"), _finding("s2", "fp_same", first_seen_scan="s1")],
                {"unchanged": 1, "new": 0, "comparable": True},
            ),
            _scenario(
                "3_changed_severity_or_risk",
                [_job("s1"), _job("s2")],
                [
                    _finding("s1", "fp_changed", severity="low", risk_score=25),
                    _finding(
                        "s2",
                        "fp_changed",
                        severity="high",
                        risk_score=75,
                        first_seen_scan="s1",
                    ),
                ],
                {"changed": 1, "unchanged": 0, "comparable": True},
            ),
            _scenario(
                "4_resolved_with_complete_coverage",
                [_job("s1"), _job("s2")],
                [_finding("s1", "fp_gone", kind="cve_match", severity="high", risk_score=75)],
                {"resolved": 1, "not_comparable": 0, "comparable": True},
            ),
            _scenario(
                "5_not_comparable_cancelled_scan",
                [_job("s1"), _job("s2", status="cancelled")],
                [_finding("s2", "fp_new")],
                {"not_comparable": 1, "comparable": False, "reasons": "not completed"},
            ),
            _scenario(
                "6_not_comparable_partial_nmap_for_cve",
                [_job("s1"), _job("s2", coverage={"nmap": "partial", "zap": "complete"})],
                [_finding("s1", "fp_cve", kind="cve_match", severity="high", risk_score=75)],
                {
                    "resolved": 0,
                    "not_comparable": 1,
                    "comparable": False,
                    "reasons": "nmap coverage is not complete",
                },
            ),
            _scenario(
                "7_not_comparable_profile_downgrade",
                [
                    _job("s1", profile="standard"),
                    _job("s2", profile="quick"),
                    _job("s0", profile="standard"),
                ],
                [
                    _finding(
                        "s1",
                        "fp_upgrade",
                        kind="cve_match",
                        severity="high",
                        risk_score=75,
                        first_seen_scan="s0",
                    )
                ],
                {
                    "resolved": 0,
                    "not_comparable": 1,
                    "comparable": False,
                    "reasons": "less thorough",
                },
            ),
        ],
        "live_api": None,
    }

    with api_client() as client:
        code, body = request(client, "GET", "/scans")
        completed = [s for s in body.get("items", []) if s.get("status") == "completed"]
        pair = None
        for b in completed:
            for a in completed:
                if (
                    a.get("target_id") == b.get("target_id")
                    and a.get("scan_id") != b.get("scan_id")
                ):
                    pair = (a["scan_id"], b["scan_id"])
                    break
            if pair:
                break
        if pair:
            c, comp = request(
                client,
                "GET",
                f"/scans/{pair[1]}/compare?baseline={pair[0]}",
            )
            out["live_api"] = {
                "baseline": pair[0],
                "comparison_scan": pair[1],
                "status_code": c,
                "comparable": comp.get("comparable"),
                "counts": comp.get("counts"),
                "not_comparable_reasons": comp.get("not_comparable_reasons"),
                "pass": c == 200 and isinstance(comp.get("counts"), dict),
            }

    out["summary"] = {
        "scenarios_total": len(out["scenarios"]),
        "scenarios_passed": sum(1 for s in out["scenarios"] if s["pass"]),
        "live_api_pass": bool(out["live_api"] and out["live_api"]["pass"]),
        "passed": all(s["pass"] for s in out["scenarios"])
        and bool(out["live_api"] and out["live_api"]["pass"]),
    }
    save_result("e5_retest_correctness.json", out)
    print("E5:", out["summary"])
    return 0 if out["summary"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
