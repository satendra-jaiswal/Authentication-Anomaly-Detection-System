"""
multiple_failed_logins.py

Detects distributed login attacks: the same user account receives failed
login attempts from MULTIPLE DIFFERENT source IPs within a short window.

How this differs from Brute Force (brute_force.py):
    Brute Force:     Many fails from ONE IP → one attacker, one machine
    Distributed ATA: Many fails from MANY IPs → botnet or proxy rotation

Why distributed attacks are more dangerous:
    Traditional brute-force defenses block or rate-limit BY IP ADDRESS.
    A botnet distributes the attack across thousands of IPs, each sending
    just 1–2 requests — staying under per-IP thresholds. This evades:
        - IP-based rate limiting
        - IP-based geoblocking
        - Traditional firewall rules

    The only way to catch this is to look at the TARGET (username),
    not the source — which is exactly what this detector does.

Real-world examples:
    - Credential stuffing botnets (e.g., Sentry MBA, SNIPR)
    - Distributed password spraying using residential proxy networks
    - Credential validation attacks from leaked database lists

Detection logic:
    For each username, in a sliding time window:
        Count the number of DISTINCT source IPs that sent failed logins.
        If distinct_fail_ips >= threshold → flag as distributed attack.

MITRE ATT&CK: T1110 - Brute Force (distributed variant)
              T1090.002 - Proxy: External Proxy (IP rotation)
"""

from datetime import timedelta
from typing import List

import pandas as pd


def detect_multiple_failed_logins(
    df: pd.DataFrame,
    distinct_ip_threshold: int = 3,
    window_minutes: int = 60,
) -> pd.DataFrame:
    """
    Detect distributed login attacks targeting a single user account
    from multiple source IPs.

    Args:
        df: DataFrame with columns
            [timestamp, username, source_ip, country, status, ...]
        distinct_ip_threshold: minimum number of distinct failing IPs
            to flag (default: 3 — conservative to avoid false positives)
        window_minutes: sliding time window to examine (default: 60 min)

    Returns:
        DataFrame of flagged events with columns:
            [username, window_start, window_end,
             distinct_fail_ips, total_failures, attacking_ips]
    """
    fails = df[df["status"] == "fail"].copy()
    if fails.empty:
        return pd.DataFrame()

    window = timedelta(minutes=window_minutes)
    results: List[dict] = []

    for user, group in fails.groupby("username"):
        group = group.sort_values("timestamp")
        timestamps: list = group["timestamp"].tolist()
        ips: list        = group["source_ip"].tolist()

        left = 0
        flagged_starts: set = set()

        for right in range(len(timestamps)):
            while timestamps[right] - timestamps[left] > window:
                left += 1

            window_ips    = ips[left : right + 1]
            distinct_ips  = set(window_ips)
            total_fails   = right - left + 1

            if len(distinct_ips) >= distinct_ip_threshold:
                w_start = timestamps[left]
                if w_start not in flagged_starts:
                    flagged_starts.add(w_start)
                    results.append({
                        "username":         user,
                        "window_start":     w_start,
                        "window_end":       timestamps[right],
                        "distinct_fail_ips": len(distinct_ips),
                        "total_failures":    total_fails,
                        "attacking_ips":     sorted(distinct_ips),
                    })

    return pd.DataFrame(results)
