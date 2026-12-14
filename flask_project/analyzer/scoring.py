"""Approximate security scoring model for SecureCode reports."""

from __future__ import annotations

from typing import Any, Dict, Iterable

SEVERITY_WEIGHTS: Dict[str, int] = {
    "Critical": 25,
    "High": 15,
    "Medium": 7,
    "Low": 3,
}

SCORE_DISCLAIMER = (
    "This security score is an approximate project metric derived from weighted static analysis "
    "findings (Critical -25, High -15, Medium -7, Low -3) starting from 100. It is not a "
    "guarantee of application security. All findings are potential issues that require manual "
    "verification alongside dynamic testing and code review."
)


def calculate_security_score(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Calculate severity totals and an approximate 0-100 project security score."""
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    penalty = 0

    for item in findings:
        sev = str(item.get("severity", "Low"))
        if sev not in counts:
            sev = "Low"
        counts[sev] += 1
        penalty += SEVERITY_WEIGHTS[sev]

    score = max(0, 100 - penalty)
    total = sum(counts.values())

    if score >= 85 and counts["Critical"] == 0:
        grade = "Low Risk (Approximate)"
    elif score >= 60 and counts["Critical"] == 0:
        grade = "Moderate Risk (Approximate)"
    elif score >= 35:
        grade = "Elevated Risk (Approximate)"
    else:
        grade = "High Risk (Approximate)"

    return {
        "score": score,
        "max_score": 100,
        "rating": grade,
        "total_vulnerabilities": total,
        "severity_counts": {
            "critical": counts["Critical"],
            "high": counts["High"],
            "medium": counts["Medium"],
            "low": counts["Low"],
        },
        "weights": SEVERITY_WEIGHTS,
        "disclaimer": SCORE_DISCLAIMER,
    }
