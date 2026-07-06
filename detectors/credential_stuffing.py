"""
credential_stuffing.py

Detects credential stuffing: a single source IP attempting logins across
many DISTINCT usernames in a short window (as opposed to brute force, which
is many attempts against ONE username).

MITRE ATT&CK: T1110.004 - Credential Stuffing
"""

import pandas as pd
from datetime import timedelta


def detect_credential_stuffing(df: pd.DataFrame, distinct_users_threshold: int = 10,
                                window_minutes: int = 10) -> pd.DataFrame:
    """
    Uses a true sliding (not fixed-calendar-bin) time window per source IP, so a
    burst that straddles a clock boundary (e.g. 10:07-10:15) is still detected.

    Args:
        df: DataFrame with columns [timestamp, username, source_ip, country, status]
        distinct_users_threshold: min number of distinct usernames from one IP to flag
        window_minutes: sliding time window (in minutes)

    Returns:
        DataFrame of flagged events with columns [source_ip, window_start, window_end, distinct_users]
    """
    window = timedelta(minutes=window_minutes)
    results = []

    for ip, group in df.groupby("source_ip"):
        group = group.sort_values("timestamp")
        timestamps = group["timestamp"].tolist()
        usernames = group["username"].tolist()

        left = 0
        flagged_starts = set()
        for right in range(len(timestamps)):
            # Slide the left pointer forward until the window is within bounds
            while timestamps[right] - timestamps[left] > window:
                left += 1

            window_usernames = set(usernames[left:right + 1])
            distinct_users = len(window_usernames)
            if distinct_users >= distinct_users_threshold:
                window_start = timestamps[left]
                if window_start not in flagged_starts:
                    flagged_starts.add(window_start)
                    results.append({
                        "source_ip": ip,
                        "window_start": window_start,
                        "window_end": timestamps[right],
                        "distinct_users": distinct_users,
                        "usernames": sorted(window_usernames),
                    })

    return pd.DataFrame(results)
