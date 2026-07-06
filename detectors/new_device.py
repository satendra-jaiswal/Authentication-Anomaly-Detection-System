"""
new_device.py

Flags the first-ever login for a given (username, source_ip) combination.
A simple proxy for "new device / new location" fingerprinting used in
real UEBA (User and Entity Behavior Analytics) systems.

MITRE ATT&CK: T1078.002 - Valid Accounts: Domain Accounts
"""

import pandas as pd


def detect_new_device(df: pd.DataFrame) -> pd.DataFrame:
    """
    Args:
        df: DataFrame with columns [timestamp, username, source_ip, country, status]

    Returns:
        DataFrame of first-seen (username, source_ip) login events
    """
    successes = df[df["status"] == "success"].copy()
    successes = successes.sort_values("timestamp")

    first_seen_mask = ~successes.duplicated(subset=["username", "source_ip"], keep="first")
    new_devices = successes[first_seen_mask]

    return new_devices[["username", "timestamp", "source_ip", "country"]]
