"""
privilege_escalation.py

Detects Privilege Escalation Indicators: events where a user account
performs a login with an elevated role (admin, superuser) under conditions
that are anomalous — specifically from a source IP the account has never
used before for privileged access.

What is Privilege Escalation?
    In a computer system, users have different permission levels:
        user      → can access their own data
        admin     → can manage users, view all data
        superuser → full system control (highest risk)

    Privilege escalation is when an attacker (or insider threat) gains
    a HIGHER permission level than they should have. It is a critical step
    in the attack lifecycle — once an attacker has admin/root, they own the
    system.

Detection logic:
    1. Filter for logins where role = 'admin' or 'superuser'
    2. For each user, build a set of known IPs used for privileged access
       (using the FIRST 30% of events as a baseline)
    3. Flag any privileged login from an IP NOT in that known set

    This detects:
    - Stolen admin credentials used from a new location
    - Lateral movement where an attacker gains admin on a new machine
    - Compromised accounts where role was unexpectedly elevated

MITRE ATT&CK: T1078.003 - Valid Accounts: Local Accounts (Privilege Abuse)
              T1078.002 - Valid Accounts: Domain Accounts
"""

from typing import List

import pandas as pd


def detect_privilege_escalation(
    df: pd.DataFrame,
    privileged_roles: tuple = ("admin", "superuser"),
    baseline_fraction: float = 0.30,
) -> pd.DataFrame:
    """
    Detect privileged logins from previously unseen source IPs.

    The baseline is built from the first `baseline_fraction` of events
    (by timestamp), simulating a "known good" historical window. Events
    AFTER the baseline that use a new IP for privileged access are flagged.

    Args:
        df: DataFrame with columns
            [timestamp, username, source_ip, role, status, country, ...]
        privileged_roles: tuple of role values that count as elevated
        baseline_fraction: proportion of earliest events used to build
            the "known IPs" baseline (default: first 30%)

    Returns:
        DataFrame of flagged events with columns:
            [username, source_ip, role, timestamp, country,
             is_new_ip, baseline_ips_count]
    """
    if "role" not in df.columns:
        return pd.DataFrame()

    results: List[dict] = []

    # Only consider successful privileged logins
    privileged = df[
        (df["role"].isin(privileged_roles)) & (df["status"] == "success")
    ].copy()

    if privileged.empty:
        return pd.DataFrame()

    for user, group in privileged.groupby("username"):
        group = group.sort_values("timestamp")

        # Build baseline from the earliest fraction of events for this user
        baseline_cutoff = int(len(group) * baseline_fraction)
        if baseline_cutoff == 0:
            # No baseline yet — flag the very first privileged login as noteworthy
            for _, row in group.iterrows():
                results.append({
                    "username":           user,
                    "source_ip":          row["source_ip"],
                    "role":               row["role"],
                    "timestamp":          row["timestamp"],
                    "country":            row["country"],
                    "is_new_ip":          True,
                    "baseline_ips_count": 0,
                })
            continue

        baseline_ips = set(group.iloc[:baseline_cutoff]["source_ip"])
        post_baseline = group.iloc[baseline_cutoff:]

        for _, row in post_baseline.iterrows():
            if row["source_ip"] not in baseline_ips:
                results.append({
                    "username":           user,
                    "source_ip":          row["source_ip"],
                    "role":               row["role"],
                    "timestamp":          row["timestamp"],
                    "country":            row["country"],
                    "is_new_ip":          True,
                    "baseline_ips_count": len(baseline_ips),
                })

    return pd.DataFrame(results)
