from __future__ import annotations

from typing import Any

from vulnforge.config import Settings

BASE_WEB: dict[str, float] = {"info": 0.0, "low": 25.0, "medium": 50.0, "high": 75.0}
KEV_BONUS = 15.0
CONFIDENCE_ADJ = {"High": 0.0, "Medium": -5.0, "Low": -10.0}
CRITICALITY_ADJ = {"low": 0.0, "medium": 5.0, "high": 10.0}
SUSPECTED_ADJ = -10.0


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
    settings: Settings | None = None,
) -> dict[str, Any]:
    base_web = settings.risk_base_web if settings else BASE_WEB
    kev_bonus = settings.risk_kev_bonus if settings else KEV_BONUS
    crit_map = settings.risk_criticality_adj if settings else CRITICALITY_ADJ
    susp_adj = settings.risk_suspected_adj if settings else SUSPECTED_ADJ
    conf_map = settings.risk_confidence_adj if settings else CONFIDENCE_ADJ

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
        base = float(base_web.get(severity, 0))
        factors.append({"name": "base", "value": base, "reason": f"web alert severity {severity}"})

    score = base
    if kev_listed:
        score += kev_bonus
        factors.append({"name": "kev", "value": kev_bonus, "reason": "listed in CISA KEV"})
    crit = float(crit_map.get(str(criticality).lower(), 0))
    if crit:
        score += crit
        factors.append(
            {
                "name": "criticality",
                "value": crit,
                "reason": f"asset criticality {criticality}",
            }
        )
    if state == "suspected":
        score += susp_adj
        factors.append(
            {
                "name": "state",
                "value": susp_adj,
                "reason": "suspected (version match or unverified)",
            }
        )
    if kind == "web_alert" and severity != "info":
        adj = float(conf_map.get(str(tool_confidence), 0))
        if adj:
            score += adj
            factors.append(
                {
                    "name": "confidence",
                    "value": adj,
                    "reason": f"ZAP confidence {tool_confidence}",
                }
            )

    score = max(0.0, min(100.0, round(score, 1)))
    return {"score": score, "band": risk_band(score), "factors": factors}
