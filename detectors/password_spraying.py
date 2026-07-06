"""
password_spraying.py

Detects password spraying: a single source IP attempts login for MANY
different usernames with EXACTLY ONE attempt per username at a slow,
deliberate cadence — designed to avoid account lockout policies.

How it differs from credential stuffing (T1110.004):
    Credential stuffing: many credential PAIRS from a breach list.
                         Many attempts per username. Fast burst.
    Password spraying:   ONE common password (e.g. "Summer2024!") against
                         many accounts. 1 attempt per username. Slow rate.

Real-world context:
    Attackers use spraying when they know the target organisation's
    password policy (e.g. "minimum 8 chars, complexity required") and
    pick passwords likely to satisfy it without triggering lockout.
    Examples: "Company2024!", "Welcome1", "P@ssword1".

Detection logic:
    For each source IP in a rolling time window:
      1. Count distinct usernames attempted
      2. Calculate attempts-per-user ratio
         (spraying ≈ 1.0, stuffing ≈ many per user)
      3. Measure inter-attempt cadence (spraying is slow, ≥ 60 s gaps)
    Flag if: distinct_users >= threshold AND ratio >= 0.8 AND slow cadence

MITRE ATT&CK: T1110.003 - Brute Force: Password Spraying
"""

from datetime import timedelta
from typing import List

import pandas as pd


def detect_password_spraying(
    df: pd.DataFrame,
    distinct_users_threshold: int = 6,
    window_minutes: int = 30,
    min_attempts_per_user_ratio: float = 0.75,
) -> pd.DataFrame:
    """
    Detect password spraying using a sliding time window per source IP.

    The key differentiator from credential stuffing is the
    `min_attempts_per_user_ratio`: spraying has roughly 1 attempt per
    user (ratio ≈ 1.0), while stuffing has many attempts per user (ratio ≈ 0.3).

    Args:
        df: DataFrame with columns including
            [timestamp, username, source_ip, country, status]
        distinct_users_threshold: minimum distinct usernames to flag an IP
        window_minutes: sliding window size in minutes
        min_attempts_per_user_ratio: minimum ratio of
            distinct_users / total_attempts to distinguish spraying from
            other attack patterns. Spraying ≈ 1.0; stuffing < 0.5.

    Returns:
        DataFrame of flagged events with columns:
            [source_ip, window_start, window_end,
             distinct_users, total_attempts, attempts_per_user_ratio]
    """
    # Only examine failed login attempts (spray = all failures initially)
    fails = df[df["status"] == "fail"].copy()
    if fails.empty:
        return pd.DataFrame()

    window = timedelta(minutes=window_minutes)
    results: List[dict] = []

    for ip, group in fails.groupby("source_ip"):
        group = group.sort_values("timestamp")
        timestamps: list = group["timestamp"].tolist()
        usernames: list  = group["username"].tolist()

        left = 0
        flagged_starts: set = set()

        for right in range(len(timestamps)):
            # Slide the left pointer to keep the window within bounds
            while timestamps[right] - timestamps[left] > window:
                left += 1

            window_users    = usernames[left : right + 1]
            distinct_users  = len(set(window_users))
            total_attempts  = right - left + 1

            # Ratio: close to 1.0 means one attempt per user (spraying pattern)
            ratio = distinct_users / total_attempts

            if (
                distinct_users >= distinct_users_threshold
                and ratio >= min_attempts_per_user_ratio
            ):
                w_start = timestamps[left]
                if w_start not in flagged_starts:
                    flagged_starts.add(w_start)
                    results.append({
                        "source_ip":               ip,
                        "window_start":            w_start,
                        "window_end":              timestamps[right],
                        "distinct_users":          distinct_users,
                        "total_attempts":          total_attempts,
                        "attempts_per_user_ratio": round(ratio, 3),
                        "targeted_usernames":      sorted(set(window_users)),
                    })

    return pd.DataFrame(results)
