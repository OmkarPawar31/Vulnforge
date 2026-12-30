from __future__ import annotations

from vulnforge.analysis.fingerprint import (
    clean_text,
    cve_fingerprint,
    normalise_path,
    path_only,
    redact,
    web_fingerprint,
)
from vulnforge.analysis.risk import compute_risk, risk_band


def test_fingerprint_stability_and_query_order() -> None:
    url_a = "http://172.28.0.10:3000//app//login?b=2&a=1"
    url_b = "http://172.28.0.10:3000/app/login?a=1&b=2"
    assert normalise_path(url_a) == "http://172.28.0.10:3000/app/login"
    assert normalise_path(url_b) == "http://172.28.0.10:3000/app/login"
    assert path_only(url_a) == "/app/login"
    assert path_only(url_b) == "/app/login"
    assert web_fingerprint("t1", "10001", "GET", url_a, "q") == web_fingerprint(
        "t1", "10001", "get", url_b, "q"
    )
    assert web_fingerprint("t1", "10001", "GET", url_a, "q") != web_fingerprint(
        "t1", "10001", "POST", url_a, "q"
    )
    assert cve_fingerprint("t1", "172.28.0.10", 80, "tcp", "cve-2021-41773") == cve_fingerprint(
        "t1", "172.28.0.10", 80, "TCP", "CVE-2021-41773"
    )


def test_redaction_and_clean_text() -> None:
    assert clean_text("a\x00b\n") == "ab"
    assert clean_text("x" * 50, 10) == "x" * 10
    sample = "Authorization: Bearer supersecret; Set-Cookie: sid=abc"
    assert "supersecret" not in redact(sample)
    assert "sid=abc" not in redact(sample)
    out = redact({"authorization": "Bearer supersecret", "cookie": "sid=abc", "ok": "value"})
    assert "supersecret" not in out
    assert "sid=abc" not in out
    assert "[REDACTED]" in out
    assert "value" in out


def test_risk_band_boundaries() -> None:
    assert risk_band(79.9) == "high"
    assert risk_band(80) == "critical"
    assert risk_band(60) == "high"
    assert risk_band(59.9) == "medium"
    assert risk_band(40) == "medium"
    assert risk_band(39.9) == "low"


def test_risk_golden_values() -> None:
    cve = compute_risk(
        kind="cve_match",
        severity="high",
        state="suspected",
        criticality="high",
        cvss_score=7.5,
        kev_listed=True,
    )
    assert cve["score"] == 75.0 + 15.0 + 10.0 - 10.0
    assert cve["band"] == "critical"
    capped = compute_risk(
        kind="cve_match",
        severity="high",
        state="validated",
        criticality="high",
        cvss_score=9.8,
        kev_listed=True,
    )
    assert capped["score"] == 100.0
    web = compute_risk(
        kind="web_alert",
        severity="medium",
        state="suspected",
        criticality="medium",
        tool_confidence="Low",
    )
    assert web["score"] == 50.0 + 5.0 - 10.0 - 10.0
    assert web["band"] == "low"
    confirmed = compute_risk(
        kind="web_alert",
        severity="high",
        state="validated",
        criticality="high",
        tool_confidence="High",
    )
    assert confirmed["score"] == 85.0
    assert confirmed["band"] == "critical"
    assert compute_risk(kind="cve_match", severity="high", state="false_positive") == {
        "score": 0,
        "band": "none",
        "factors": [{"name": "state", "value": 0, "reason": "finding is false_positive"}],
    }
    assert compute_risk(kind="cve_match", severity="high", state="resolved")["score"] is None
