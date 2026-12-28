from __future__ import annotations

from typing import Any

BASE_WEB = {"info": 0, "low": 25, "medium": 50, "high": 75}
CONFIDENCE_ADJ = {"High": 0, "Medium": -5, "Low": -10}
CRITICALITY_ADJ = {"low": 0, "medium": 5, "high": 10}


def risk_band(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def compute_risk(
    *,
    kind: str,
    severity: str,
    state: str,
    criticality: str = "medium",
    cvss_score: float | None = None,
    kev_listed: bool = False,
    tool_confidence: str | None = None,
) -> dict[str, Any]:
    factors: list[dict[str, Any]] = []
    if state in {"false_positive", "resolved"}:
        return {
            "score": 0 if state == "false_positive" else None,
            "band": "none",
            "factors": [{"name": "state", "value": 0, "reason": f"finding is {state}"}],
        }

    if kind == "cve_match":
        if cvss_score is not None:
            base = max(0.0, min(10.0, cvss_score)) * 10
            base_reason = f"CVSS v3.x base score {cvss_score} x 10"
        else:
            base = 30.0
            base_reason = "CVSS unavailable; default 30 (unrated)"
        factors.append({"name": "base", "value": base, "reason": base_reason})
    else:
        base = float(BASE_WEB.get(severity, 0))
        factors.append({"name": "base", "value": base, "reason": f"web alert severity {severity}"})

    score = base
    if kev_listed:
        score += 15
        factors.append({"name": "kev", "value": 15, "reason": "listed in CISA KEV"})
    crit = CRITICALITY_ADJ.get(str(criticality).lower(), 0)
    if crit:
        score += crit
        factors.append({"name": "criticality", "value": crit, "reason": f"asset criticality {criticality}"})
    if state == "suspected":
        score -= 10
        factors.append({"name": "state", "value": -10, "reason": "suspected (version match or unverified)"})
    if kind == "web_alert" and severity != "info":
        adj = CONFIDENCE_ADJ.get(str(tool_confidence), 0)
        if adj:
            score += adj
            factors.append({"name": "confidence", "value": adj, "reason": f"ZAP confidence {tool_confidence}"})

    score = max(0.0, min(100.0, round(score, 1)))
    return {"score": score, "band": risk_band(score), "factors": factors}
