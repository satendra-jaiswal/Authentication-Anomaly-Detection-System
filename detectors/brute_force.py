"""
brute_force.py

Detects brute-force login attempts: repeated failed logins for the same
username within a short time window.

MITRE ATT&CK: T1110 - Brute Force
"""

import pandas as pd


def detect_brute_force(df: pd.DataFrame, fail_threshold: int = 5, window_minutes: int = 5) -> pd.DataFrame:
    """
    Args:
        df: DataFrame with columns [timestamp, username, source_ip, country, status]
        fail_threshold: minimum number of failed attempts to flag
        window_minutes: rolling time window (in minutes) to check

    Returns:
        DataFrame of flagged events with columns [username, window_start, fail_count]
    """
    fails = df[df["status"] == "fail"].copy()
    if fails.empty:
        return pd.DataFrame(columns=["username", "window_start", "fail_count"])

    fails = fails.set_index("timestamp").sort_index()

    results = []
    for user, group in fails.groupby("username"):
        counts = group["status"].resample(f"{window_minutes}min").count()
        flagged = counts[counts >= fail_threshold]
        for window_start, fail_count in flagged.items():
            results.append({
                "username": user,
                "window_start": window_start,
                "fail_count": int(fail_count),
            })

    return pd.DataFrame(results)
