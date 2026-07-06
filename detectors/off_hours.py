"""
off_hours.py

Detects successful logins occurring during off-hours (e.g., 12 AM - 5 AM),
which may indicate compromised credentials or insider misuse.

MITRE ATT&CK: T1078 - Valid Accounts
"""

import pandas as pd


def detect_off_hours(df: pd.DataFrame, start_hour: int = 0, end_hour: int = 5) -> pd.DataFrame:
    """
    Detects successful logins that fall within the configured off-hours window.

    Supports both same-day windows (e.g. 0 to 5) and cross-midnight windows
    (e.g. 22 to 5). Cross-midnight detection uses OR logic instead of AND,
    because no single hour can be simultaneously >= 22 AND <= 5.

    Args:
        df: DataFrame with columns [timestamp, username, source_ip, country, status]
        start_hour: start of off-hours window (24h format, inclusive).
                    E.g. 0 = midnight, 22 = 10 PM.
        end_hour:   end of off-hours window (24h format, inclusive).
                    E.g. 5 = 5 AM.

    Returns:
        DataFrame of flagged successful logins occurring in the off-hours window,
        with an extra 'hour' column showing which hour triggered the flag.

    Examples:
        start_hour=0,  end_hour=5  → flags hours 0,1,2,3,4,5  (midnight to 5 AM)
        start_hour=22, end_hour=5  → flags hours 22,23,0,1,2,3,4,5 (10 PM to 5 AM)
    """
    successes = df[df["status"] == "success"].copy()
    successes["hour"] = successes["timestamp"].dt.hour

    if start_hour <= end_hour:
        # Normal window: e.g. 0 to 5 — hour must be >= 0 AND <= 5
        mask = (successes["hour"] >= start_hour) & (successes["hour"] <= end_hour)
    else:
        # Cross-midnight window: e.g. 22 to 5 — hour is >= 22 OR <= 5
        # (no hour can be both >= 22 and <= 5 simultaneously)
        mask = (successes["hour"] >= start_hour) | (successes["hour"] <= end_hour)

    flagged = successes[mask]
    return flagged[["username", "timestamp", "source_ip", "country", "hour"]]
