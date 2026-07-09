"""
alert_generator.py

Merges results from all 11 detectors into unified, per-user structured
alerts with risk scores, severity labels, MITRE ATT&CK mappings, and
remediation recommendations — mimicking the JSON alert format a real
SIEM (Splunk, Sentinel, QRadar) would emit.

Design pattern:
    Each detector returns a DataFrame with different columns, but they
    all have at least one way to identify the affected user (either a
    'username' column or a 'usernames' list column). This module
    normalises those differences into a single format.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Dict, List

import pandas as pd

from engine.risk_scorer import score_and_classify

logger = logging.getLogger(__name__)


# ── Column schemas for each detector ─────────────────────────────────────────
# Maps detector name → the column(s) used to extract affected usernames.
# "username_col"  → single username per row
# "usernames_col" → list of usernames per row (credential_stuffing style)

_DETECTOR_USERNAME_SCHEMA: Dict[str, dict] = {
    "brute_force":            {"type": "username_col",  "col": "username"},
    "impossible_travel":      {"type": "username_col",  "col": "username"},
    "credential_stuffing":    {"type": "usernames_col", "col": "usernames"},
    "off_hours":              {"type": "username_col",  "col": "username"},
    "new_device":             {"type": "username_col",  "col": "username"},
    "password_spraying":      {"type": "usernames_col", "col": "targeted_usernames"},
    "mfa_bypass":             {"type": "username_col",  "col": "username"},
    "privilege_escalation":   {"type": "username_col",  "col": "username"},
    "account_takeover":       {"type": "username_col",  "col": "username"},
    "suspicious_ip":          {"type": "username_col",  "col": "username"},
    "multiple_failed_logins": {"type": "username_col",  "col": "username"},
}


def _collect_user_detections(
    detector_results: Dict[str, pd.DataFrame]
) -> Dict[str, set]:
    """
    Build a mapping of: username → set of detector names that fired for them.

    This is the core aggregation step. We iterate over every detector's
    result DataFrame and extract the affected usernames, building up a
    dict that tells us "which detectors fired for user X?".

    Returns:
        Dict[str, set]: e.g. {"alice": {"brute_force", "off_hours"}, ...}
    """
    user_detections: Dict[str, set] = {}

    for detector_name, result_df in detector_results.items():
        if result_df is None or result_df.empty:
            continue

        schema = _DETECTOR_USERNAME_SCHEMA.get(detector_name, {})

        if schema.get("type") == "username_col":
            col = schema.get("col", "username")
            if col in result_df.columns:
                for user in result_df[col].unique():
                    user_detections.setdefault(str(user), set()).add(detector_name)

        elif schema.get("type") == "usernames_col":
            col = schema.get("col", "usernames")
            if col in result_df.columns:
                for username_list in result_df[col]:
                    if isinstance(username_list, list):
                        for user in username_list:
                            user_detections.setdefault(str(user), set()).add(detector_name)

    return user_detections


def generate_alerts(
    detector_results: Dict[str, pd.DataFrame],
    weights: dict,
    thresholds: dict,
    mitre_mapping: dict,
) -> List[dict]:
    """
    Generate structured, risk-scored alerts from all detector results.

    For each user that triggered at least one detector:
        1. Collect all fired detector names
        2. Compute weighted risk score (0–100)
        3. Classify severity (Low / Medium / High / Critical)
        4. Map detections to MITRE ATT&CK technique IDs
        5. Assemble recommended remediation actions
        6. Build the alert dict

    Args:
        detector_results: dict mapping detector name → result DataFrame
        weights: risk weight per detector (from config.yaml)
        thresholds: severity score thresholds (from config.yaml)
        mitre_mapping: detector → MITRE info (from mitre_mapping.json)

    Returns:
        List of alert dicts sorted by risk_score descending (highest risk first).
    """
    user_detections = _collect_user_detections(detector_results)

    if not user_detections:
        logger.warning("No detections found — alerts list will be empty.")
        return []

    alerts = []
    now = datetime.now(timezone.utc)
    generated_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    for idx, (user, detections) in enumerate(user_detections.items(), start=1):
        detections_list = sorted(detections)
        score, severity = score_and_classify(detections_list, weights, thresholds)

        # Deduplicate MITRE technique IDs (multiple detectors can map to same technique)
        mitre_ids = sorted({
            f"{mitre_mapping[d]['technique_id']} - {mitre_mapping[d]['technique_name']}"
            for d in detections_list
            if d in mitre_mapping
        })

        # Collect unique recommended actions in detection order
        recommended_actions = list(dict.fromkeys(
            mitre_mapping[d]["recommended_action"]
            for d in detections_list
            if d in mitre_mapping
        ))

        alert = {
            "alert_id":           f"ALT-{now.year}-{idx:05d}",
            "generated_at":       generated_at,
            "username":           user,
            "detections":         detections_list,
            "detection_count":    len(detections_list),
            "risk_score":         score,
            "severity":           severity,
            "mitre_attack":       mitre_ids,
            "recommended_action": " | ".join(recommended_actions),
        }
        alerts.append(alert)

    # Sort by risk score (highest first) — analysts triage critical alerts first
    alerts.sort(key=lambda a: a["risk_score"], reverse=True)
    return alerts


def save_alerts(alerts: List[dict], output_path: str) -> None:
    """
    Save alerts list as formatted JSON.

    Uses indent=2 for human readability (important for audits and
    incident response — people need to read this file directly).
    """
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2, default=str)
    logger.info(f"Saved {len(alerts)} alerts → {output_path}")
