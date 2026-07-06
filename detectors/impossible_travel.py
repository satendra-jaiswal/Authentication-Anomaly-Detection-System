"""
impossible_travel.py

Detects "impossible travel": the same user logging in from two different
countries within a time window too short for real-world travel.

MITRE ATT&CK: T1078 - Valid Accounts
"""

import pandas as pd


def detect_impossible_travel(df: pd.DataFrame, max_minutes_between: int = 60) -> pd.DataFrame:
    """
    Args:
        df: DataFrame with columns [timestamp, username, source_ip, country, status]
        max_minutes_between: max minutes allowed between logins from different
            countries before it's flagged as implausible

    Returns:
        DataFrame of flagged events with from/to country and time gap
    """
    successes = df[df["status"] == "success"].copy()
    successes = successes.sort_values(["username", "timestamp"])

    successes["prev_country"] = successes.groupby("username")["country"].shift(1)
    successes["prev_time"] = successes.groupby("username")["timestamp"].shift(1)
    successes["minutes_since_prev"] = (
        successes["timestamp"] - successes["prev_time"]
    ).dt.total_seconds() / 60

    flagged = successes[
        (successes["prev_country"].notna())
        & (successes["country"] != successes["prev_country"])
        & (successes["minutes_since_prev"] <= max_minutes_between)
    ].copy()

    flagged = flagged.rename(columns={
        "prev_country": "from_country",
        "country": "to_country",
    })

    return flagged[[
        "username", "timestamp", "from_country", "to_country",
        "minutes_since_prev", "source_ip",
    ]]
