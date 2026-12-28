from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


def _md_escape(text: object) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def build_report(scan: dict[str, Any], findings: list[dict[str, Any]], comparison: dict[str, Any] | None = None) -> dict[str, Any]:
    ranked = [f for f in findings if f.get("severity") != "info"]
    ranked.sort(key=lambda f: (-(float((f.get("risk") or {}).get("score") or 0)), str(f.get("severity", "")), str(f.get("title", ""))))
    summary = {
        "scan_id": scan.get("scan_id"),
        "target_id": scan.get("target_id"),
        "status": scan.get("status"),
        "profile": scan.get("profile"),
        "created_at": scan.get("created_at"),
        "finished_at": scan.get("finished_at"),
        "coverage": scan.get("coverage", {}),
        "stats": scan.get("stats", {}),
        "finding_count": len(findings),
        "ranked_count": len(ranked),
    }
    lines: list[str] = []
    lines.append("# VulnForge Scan Report")
    lines.append("")
    lines.append(f"- Scan: `{summary['scan_id']}`")
    lines.append(f"- Target: `{summary['target_id']}`")
    lines.append(f"- Status: {summary['status']}")
    lines.append(f"- Profile: {summary['profile']}")
    lines.append(f"- Coverage: nmap={((summary['coverage'] or {}).get('nmap'))} zap={((summary['coverage'] or {}).get('zap'))}")
    stats = summary["stats"] or {}
    lines.append(f"- Stats: open_ports={stats.get('open_ports', '-')} findings={stats.get('findings', len(findings))} kev_matches={stats.get('kev_matches', '-')}")
    lines.append("")
    lines.append("## Findings")
    if not ranked:
        lines.append("")
        lines.append("No ranked findings.")
    else:
        lines.append("")
        lines.append("| Severity | Risk | State | Title | Evidence |")
        lines.append("|---|---:|---|---|---|")
        for f in ranked:
            risk = f.get("risk") or {}
            evidence = f.get("evidence")
            if isinstance(evidence, dict):
                ev = ", ".join(f"{k}={v}" for k, v in list(evidence.items())[:4])
            else:
                ev = str(evidence or "")
            lines.append(
                f"| {_md_escape(f.get('severity'))} | {_md_escape(risk.get('score', '-'))} | {_md_escape(f.get('state'))} | {_md_escape(f.get('title'))} | {_md_escape(ev)[:120]} |"
            )
    if comparison:
        lines.append("")
        lines.append("## Retest Comparison")
        counts = comparison.get("counts") or {}
        lines.append("")
        lines.append(f"- Baseline: `{comparison.get('scan_a')}`")
        lines.append(f"- Current: `{comparison.get('scan_b')}`")
        for k in ["new", "resolved", "changed", "unchanged", "not_comparable"]:
            lines.append(f"- {k}: {counts.get(k, 0)}")
    lines.append("")
    lines.append(f"_Generated: {datetime.now(UTC).isoformat()}_")
    return {"summary": summary, "findings": ranked, "comparison": comparison, "markdown": "\n".join(lines)}
