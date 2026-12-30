from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from vulnforge.analysis.findings import MAX_CVES_PER_SERVICE
from vulnforge.config import Settings
from vulnforge.scanner.profiles import get_profile

LIMITATIONS_TEXT = (
    "Automated scanning does not find every flaw, version matches are not proof of "
    "vulnerability (distribution backports may fix a flaw without changing the version "
    "string), and business-logic and access-control flaws need manual testing. All CVE "
    "findings begin as suspected until verified by a tester. Exposure is not scored in v1 "
    "(every lab service is reachable from the scanner). Active ZAP scanning is disabled "
    "in this deployment; web analysis uses passive ZAP only inside a context restricted "
    "to the validated target origin."
)


def _md_escape(text: object) -> str:
    s = str(text if text is not None else "")
    s = "".join(ch for ch in s if ch == "\n" or ord(ch) >= 32)
    return s.replace("|", "\\|").replace("\r", " ").replace("\n", " ")[:2000]


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value or "-")


def _risk_score(f: dict[str, Any]) -> float:
    val = (f.get("risk") or {}).get("score")
    return float(val) if isinstance(val, (int, float)) else 0.0


def _evidence_text(f: dict[str, Any]) -> str:
    ev = f.get("evidence")
    if isinstance(ev, dict):
        return ", ".join(f"{k}={v}" for k, v in list(ev.items())[:8])
    return str(ev or "")


def to_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    auth = report.get("authorisation_scope") or {}
    meth = report.get("methodology") or {}
    tools = report.get("tool_versions") or {}
    cov = report.get("coverage") or {}
    lines: list[str] = [
        "# VulnForge Scan Report",
        "",
        f"- Scan: `{s.get('scan_id')}`",
        f"- Target: `{auth.get('target_name') or s.get('target_id')}` "
        f"(`{auth.get('target_value') or s.get('target_id')}`)",
        f"- Status: {s.get('status')}",
        f"- Profile: {s.get('profile')}",
        f"- Created: {_iso(s.get('created_at'))} | Finished: {_iso(s.get('finished_at'))} "
        f"| Duration (s): {_md_escape(s.get('duration_s'))}",
        f"- Coverage: nmap={cov.get('nmap')} zap={cov.get('zap')}",
        f"- NVD status: {tools.get('nvd_status', '-')} "
        f"(fetched: {_iso(tools.get('nvd_fetched_at'))}) "
        f"| KEV status: {tools.get('kev_status', '-')} "
        f"catalog: {tools.get('kev_catalog_date', '-')}",
        "",
        "## Authorisation and Scope",
        "",
        f"- Target kind: {_md_escape(auth.get('target_kind'))}",
        f"- Tags: {_md_escape(', '.join(auth.get('tags') or []))}",
        f"- Criticality: {_md_escape(auth.get('criticality'))}",
        f"- Allowed CIDRs: {_md_escape(auth.get('allowed_cidrs'))} "
        f"| Deny CIDRs: {_md_escape(auth.get('deny_cidrs'))}",
    ]
    att = auth.get("attestation") or {}
    if att:
        lines += [
            f"- Attestation: confirmed={att.get('confirmed')} "
            f"basis={_md_escape(att.get('basis'))} "
            f"by={_md_escape(att.get('authorised_by'))} "
            f"confirmed_by={_md_escape(att.get('confirmed_by'))} "
            f"at={_iso(att.get('confirmed_at'))}",
            f"- Authorisation note: {_md_escape(att.get('note'))}",
        ]
    lines += [
        "",
        "## Methodology and Tool Versions",
        "",
        f"- Nmap: {_md_escape(tools.get('nmap'))} | ZAP: {_md_escape(tools.get('zap'))}",
    ]
    for note in meth.get("notes") or []:
        lines.append(f"- {note}")
    lines += [
        "",
        "### Scope Check Log",
        "",
        "| Stage | Tool | Allowed | Reasons |",
        "|---|---|---|---|",
    ]
    for sc in report.get("scope_checks") or []:
        lines.append(
            f"| {_md_escape(sc.get('stage'))} | {_md_escape(sc.get('tool', '-'))} "
            f"| {sc.get('allowed')} | {_md_escape(', '.join(sc.get('reasons') or []))} |"
        )

    bs = report.get("summary_by_band") or {}
    st = report.get("summary_by_state") or {}
    lines += [
        "",
        "## Summary (open ranked findings exclude informational, false positive "
        "and resolved items)",
        "",
        f"- Open ranked findings: {s.get('open_ranked_count', s.get('ranked_count', 0))} "
        f"| Informational: {s.get('info_count', 0)} "
        f"| KEV-listed open: {s.get('kev_open_count', 0)}",
        f"- By risk band: critical={bs.get('critical', 0)}, high={bs.get('high', 0)}, "
        f"medium={bs.get('medium', 0)}, low={bs.get('low', 0)}",
        "- By state: " + ", ".join(f"{k}={v}" for k, v in sorted(st.items())),
        "",
        "## Open Ranked Findings",
        "",
    ]
    open_findings = report.get("open_findings", report.get("findings", []))
    if not open_findings:
        lines.append("No open ranked findings.")
    for idx, f in enumerate(open_findings, 1):
        risk = f.get("risk") or {}
        kev = f.get("kev") or {}
        cvss = f.get("cvss") or {}
        lines += [
            f"### {idx}. {_md_escape(f.get('title'))}",
            "",
            f"- Kind: {f.get('kind')} | Severity: {f.get('severity')} "
            f"| State: {f.get('state')} | Risk score: {risk.get('score', '-')} "
            f"({risk.get('band', '-')}) | KEV listed: {kev.get('listed', False)}",
            f"- Location: port={f.get('port', '-')} "
            f"url_path={_md_escape(f.get('url_path'))} "
            f"parameter={_md_escape(f.get('parameter'))} "
            f"method={_md_escape(f.get('method'))}",
            f"- CVSS: {cvss.get('score', '-')} ({_md_escape(cvss.get('vector'))}) "
            f"| CWE: {_md_escape(f.get('cwe'))} "
            f"| Tool confidence: {_md_escape(f.get('tool_confidence'))}",
            f"- Evidence: `{_md_escape(_evidence_text(f))[:1500]}`",
            f"- Remediation: {_md_escape(f.get('remediation'))}",
        ]
        for fac in (risk.get("factors") or [])[:10]:
            lines.append(
                f"  - Risk factor `{_md_escape(fac.get('name'))}`: "
                f"{fac.get('value')} ({_md_escape(fac.get('reason'))})"
            )
        refs = f.get("references") or []
        if refs:
            lines.append(f"- References: {_md_escape(', '.join(str(r) for r in refs[:5]))}")

    lines += ["", "## Informational Findings (excluded from risk ranking)", ""]
    info = report.get("informational") or []
    if not info:
        lines.append("None.")
    for f in info[:100]:
        lines.append(
            f"- [{_md_escape(f.get('state'))}] {_md_escape(f.get('title'))} "
            f"({_md_escape(f.get('url_path'))})"
        )

    lines += ["", "## False Positive and Resolved Findings in This Scan", ""]
    for label, key in (("False positives", "false_positives"), ("Resolved", "resolved_in_scan")):
        subset = report.get(key) or []
        lines.append(f"- {label}: {len(subset)}")
        for f in subset[:50]:
            lines.append(f"  - {_md_escape(f.get('title'))}")

    lines += ["", "## Services and Ports Not Assessed", ""]
    unassessed = report.get("unassessed_services") or []
    if not unassessed:
        lines.append("- None from service detection, or no services without version/CPE.")
    for u in unassessed[:100]:
        lines.append(
            f"- {u.get('address')}:{u.get('port')}/{u.get('proto')} "
            f"service={_md_escape(u.get('service'))} "
            f"product={_md_escape(u.get('product'))} "
            f"version={_md_escape(u.get('version'))}: {_md_escape(u.get('reason'))}"
        )
    for note in report.get("unassessed_notes") or []:
        lines.append(f"- {note}")

    trunc = report.get("cve_truncation") or []
    if trunc:
        lines += ["", "## CVE Per-Service Truncation (top 50 by CVSS)", ""]
        for t in trunc:
            lines.append(
                f"- {t.get('address')}:{t.get('port')} ({_md_escape(t.get('cpe'))}): "
                f"kept {t.get('kept')} of {t.get('nvd_total')} "
                f"(omitted {t.get('omitted')})"
            )

    lines += ["", "## Retest Comparison", ""]
    comp = report.get("comparison")
    if comp:
        counts = comp.get("counts") or {}
        lines.append(
            f"- Baseline: `{comp.get('scan_a')}` "
            f"| Current: `{comp.get('scan_b')}` "
            f"| Comparable: {comp.get('comparable')}"
        )
        for k in ["new", "resolved", "changed", "unchanged", "not_comparable"]:
            lines.append(f"- {k}: {counts.get(k, 0)}")
        for reason in comp.get("not_comparable_reasons") or []:
            lines.append(f"- Not-comparable reason: {_md_escape(reason)}")
    else:
        lines.append(
            "No baseline selected (pass baseline=<scan_id> to include a retest comparison)."
        )
    lines += [
        "",
        "## Limitations",
        "",
        report.get("limitations", LIMITATIONS_TEXT),
        "",
        f"_Generated: {datetime.now(UTC).isoformat()}_",
    ]
    return "\n".join(lines)


def build_report(
    scan: dict[str, Any],
    findings: list[dict[str, Any]],
    comparison: dict[str, Any] | None = None,
    *,
    target: dict[str, Any] | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    for f in findings:
        f.setdefault("state", "suspected")
        risk = f.get("risk") or {}
        if "score" not in risk:
            f["risk"] = {"score": f.get("risk_score"), "band": None, "factors": []}

    non_info = [f for f in findings if f.get("severity") != "info"]
    info_list = sorted(
        [f for f in findings if f.get("severity") == "info"],
        key=lambda f: str(f.get("title") or ""),
    )
    open_ranked = sorted(
        [f for f in non_info if f.get("state") in {"suspected", "validated"}],
        key=lambda f: -_risk_score(f),
    )
    fp_list = [f for f in non_info if f.get("state") == "false_positive"]
    resolved_list = [f for f in non_info if f.get("state") == "resolved"]
    ranked = sorted(non_info, key=lambda f: (-_risk_score(f), str(f.get("title") or "")))

    by_band = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in open_ranked:
        band = str((f.get("risk") or {}).get("band") or "")
        if band not in by_band:
            score = _risk_score(f)
            band = (
                "critical"
                if score >= 80
                else "high"
                if score >= 60
                else "medium"
                if score >= 40
                else "low"
            )
        by_band[band] += 1
    by_state: dict[str, int] = {}
    for f in findings:
        st = str(f.get("state") or "suspected")
        by_state[st] = by_state.get(st, 0) + 1
    kev_open = sum(1 for f in open_ranked if (f.get("kev") or {}).get("listed"))

    cov = scan.get("coverage") or {}
    target = target or {}
    att = target.get("attestation") or {}
    snapshot = scan.get("target_snapshot") or {}
    allowed_cidrs = settings.scope_allowed_cidrs if settings else "172.28.0.0/24"
    deny_cidrs = settings.scope_deny_cidrs if settings else "172.28.0.2/32,172.28.0.3/32"

    q_args = " ".join(get_profile("quick").args)
    s_args = " ".join(get_profile("standard").args)
    methodology_notes = [
        "Nmap fixed profiles (enum-selected, list argv, no shell, "
        "TCP connect only -sT -Pn, no scripts): "
        f"quick=[{q_args}]; standard=[{s_args}]",
        "Scope re-validated at registration, scan creation (and retest), "
        "and inside the scanner before Nmap and again before ZAP.",
        "ZAP passive-only mode: context include regex anchored to validated "
        "URL origin with followRedirects=false, spider max depth 3 "
        "(max 5 min), passive queue drain max 5 min; active ZAP disabled.",
        f"CVE matching converts Nmap CPE 2.2 to CPE 2.3 and queries NVD API 2.0 "
        f"(cpeName, cached 7 days); capped at {MAX_CVES_PER_SERVICE} CVEs "
        "per service (highest CVSS first).",
        "Risk model: CVE base = CVSS v3.x x 10 (30 if unrated), "
        "web base High 75 / Medium 50 / Low 25; +15 KEV, "
        "criticality low 0 / medium +5 / high +10, suspected -10, "
        "ZAP confidence High 0 / Medium -5 / Low -10; "
        "false_positive score 0; bands 80/60/40.",
        "Exposure is not scored in v1 (every lab service is reachable from the scanner).",
        "Finding lifecycle: all matches start as suspected "
        "(version matches are not proof; distribution backports caveat applies).",
    ]
    unassessed_notes = [
        "Closed and filtered ports are recorded in per-host results "
        "but are not service-version assessed.",
        f"Coverage gaps limit assessment: nmap={cov.get('nmap')}, zap={cov.get('zap')} "
        "(only complete coverage with a sufficient profile can resolve prior findings).",
        "Active ZAP is disabled, so flaws reachable only via active attack payloads "
        "(business logic, access control, injection execution) are not tested.",
    ]
    stats = scan.get("stats") or {}
    duration_s = stats.get("duration_s")
    summary = {
        "scan_id": scan.get("scan_id"),
        "target_id": scan.get("target_id"),
        "status": scan.get("status"),
        "profile": scan.get("profile"),
        "created_at": scan.get("created_at"),
        "started_at": scan.get("started_at"),
        "finished_at": scan.get("finished_at"),
        "duration_s": duration_s,
        "coverage": cov,
        "stats": stats,
        "finding_count": len(findings),
        "ranked_count": len(open_ranked),
        "open_ranked_count": len(open_ranked),
        "info_count": len(info_list),
        "kev_open_count": kev_open,
    }
    report = {
        "summary": summary,
        "summary_by_band": by_band,
        "summary_by_state": by_state,
        "findings": ranked,
        "open_findings": open_ranked,
        "informational": info_list,
        "false_positives": fp_list,
        "resolved_in_scan": resolved_list,
        "comparison": comparison,
        "authorisation_scope": {
            "target_name": target.get("name") or snapshot.get("name"),
            "target_kind": target.get("kind") or snapshot.get("kind"),
            "target_value": target.get("value") or snapshot.get("value"),
            "tags": target.get("tags") or snapshot.get("tags") or [],
            "criticality": target.get("criticality") or snapshot.get("criticality") or "medium",
            "allowed_cidrs": allowed_cidrs,
            "deny_cidrs": deny_cidrs,
            "attestation": att,
        },
        "methodology": {
            "nvd_retrieved_at": _iso(scan.get("nvd_fetched_at"))
            if scan.get("nvd_fetched_at")
            else None,
            "kev_catalog_date": scan.get("kev_catalog_date"),
            "notes": methodology_notes,
        },
        "tool_versions": {
            **(scan.get("tool_versions") or {}),
            "nvd_status": scan.get("nvd_status") or "unknown",
            "nvd_fetched_at": scan.get("nvd_fetched_at"),
            "kev_status": scan.get("kev_status") or "unknown",
            "kev_catalog_date": scan.get("kev_catalog_date"),
        },
        "coverage": cov,
        "scope_checks": scan.get("scope_checks") or [],
        "unassessed_services": scan.get("unassessed_services") or [],
        "unassessed_notes": unassessed_notes,
        "not_comparable": scan.get("not_comparable") or [],
        "cve_truncation": scan.get("cve_truncation") or [],
        "limitations": LIMITATIONS_TEXT,
    }
    report["markdown"] = to_markdown(report)
    return report
