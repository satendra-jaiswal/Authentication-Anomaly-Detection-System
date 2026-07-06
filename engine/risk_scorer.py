"""
risk_scorer.py

Combines individual detector flags into a single weighted risk score and
severity classification, similar to how real SIEM/UEBA platforms triage
alerts for analysts.
"""

from typing import Dict, List, Tuple


def compute_risk_score(detections: List[str], weights: Dict[str, int]) -> int:
    """
    Args:
        detections: list of detector names that fired for this event,
            e.g. ["brute_force", "off_hours"]
        weights: mapping of detector name -> risk weight (from config.yaml)

    Returns:
        Total risk score (int), capped at 100.
    """
    score = sum(weights.get(d, 0) for d in detections)
    return min(score, 100)


def classify_severity(score: int, thresholds: Dict[str, int]) -> str:
    """
    Args:
        score: risk score (0-100)
        thresholds: dict with 'critical', 'high', 'medium' keys (from config.yaml)

    Returns:
        Severity label: "Critical" | "High" | "Medium" | "Low"
    """
    if score >= thresholds.get("critical", 80):
        return "Critical"
    elif score >= thresholds.get("high", 50):
        return "High"
    elif score >= thresholds.get("medium", 20):
        return "Medium"
    return "Low"


def score_and_classify(detections: List[str], weights: Dict[str, int],
                        thresholds: Dict[str, int]) -> Tuple[int, str]:
    """Convenience wrapper: returns (score, severity) in one call."""
    score = compute_risk_score(detections, weights)
    severity = classify_severity(score, thresholds)
    return score, severity
