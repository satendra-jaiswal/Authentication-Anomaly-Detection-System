"""
account_takeover.py

Detects Account Takeover (ATO) Indicators by identifying a composite of
high-confidence signals that together strongly suggest an account has been
compromised and is being accessed by an unauthorized party.

What is Account Takeover?
    ATO occurs when an attacker successfully authenticates as a legitimate
    user — usually after obtaining credentials through phishing, credential
    stuffing, dark web purchases, or social engineering.

    Unlike brute force (which is noisy and leaves many failures), a
    successful ATO often looks like a SINGLE CLEAN LOGIN — because the
    attacker has the real password. This makes it much harder to detect.

Why composite signals?
    No single signal is reliable alone:
    - New IP alone → could be the user traveling
    - Off-hours alone → could be the user working late
    - No MFA alone → could be an MFA-exempt system

    But: NEW IP + OFF-HOURS + NO MFA FAILURES = very suspicious together.
    This is called "signal stacking" and is how modern UEBA systems work.

ATO Indicator patterns detected:
    Pattern A — Clean takeover:
        Successful login from a NEVER-SEEN-BEFORE IP, during off-hours
        (midnight–5 AM), with no prior failed attempts in the last hour.
    Pattern B — MFA circumvented during off-hours:
        Successful login with mfa_status='none' for a user who normally
        uses MFA, during off-hours, from a new IP.

MITRE ATT&CK: T1078 - Valid Accounts
              T1586 - Compromise Accounts
"""

from datetime import timedelta
from typing import List

import pandas as pd


def detect_account_takeover(
    df: pd.DataFrame,
    off_hours_start: int = 0,
    off_hours_end: int   = 5,
    lookback_minutes: int = 60,
) -> pd.DataFrame:
    """
    Detect account takeover indicators using composite signal analysis.

    Flags events where a successful login meets ALL of:
        1. Hour falls within off-hours window
        2. Source IP has never been seen for this user before
        3. No failed attempts from this IP in the lookback window
           (clean logins are more suspicious than noisy ones)

    Additionally flags (Pattern B):
        4. User has MFA history but this login has mfa_status='none'

    Args:
        df: DataFrame with columns
            [timestamp, username, source_ip, country, status,
             mfa_status, role, ...]
        off_hours_start: start of suspicious login window (24h, inclusive)
        off_hours_end:   end of suspicious login window (24h, inclusive)
        lookback_minutes: how far back to look for prior failures (minutes)

    Returns:
        DataFrame of flagged events with an 'ato_pattern' column describing
        which indicator(s) triggered.
    """
    if df.empty:
        return pd.DataFrame()

    df = df.copy()
    df["hour"] = df["timestamp"].dt.hour
    df = df.sort_values("timestamp")

    # Determine off-hours mask (supports cross-midnight windows)
    if off_hours_start <= off_hours_end:
        off_hours_mask = (df["hour"] >= off_hours_start) & (df["hour"] <= off_hours_end)
    else:
        off_hours_mask = (df["hour"] >= off_hours_start) | (df["hour"] <= off_hours_end)

    successes = df[(df["status"] == "success") & off_hours_mask].copy()
    if successes.empty:
        return pd.DataFrame()

    results: List[dict] = []
    lookback = timedelta(minutes=lookback_minutes)

    # Build a lookup: user → chronological list of (timestamp, source_ip)
    # for successful logins. We need timestamps (not just a flat set) so
    # that "known IP" only counts logins that happened BEFORE the login
    # being evaluated — otherwise a login is trivially "known" against
    # itself, or (if naively excluded by value) every repeat IP looks new.
    user_login_history: dict = {}
    for _, row in df[df["status"] == "success"].iterrows():
        user_login_history.setdefault(row["username"], []).append(
            (row["timestamp"], row["source_ip"])
        )

    # Build MFA history per user
    has_mfa_history: dict = {}
    if "mfa_status" in df.columns:
        for user, group in df.groupby("username"):
            has_mfa_history[user] = (group["mfa_status"] == "pass").any()

    for _, row in successes.iterrows():
        user       = row["username"]
        ip         = row["source_ip"]
        ts         = row["timestamp"]
        patterns   = []

        # Signal 1: Never-seen IP for this user, based on logins strictly
        # before this one (prior IP usage, not the current row itself).
        prior_ips = {
            prior_ip for prior_ts, prior_ip in user_login_history.get(user, [])
            if prior_ts < ts
        }
        is_new_ip = ip not in prior_ips

        if not is_new_ip:
            continue   # IP is known — not suspicious by this rule

        # Signal 2: No prior failures from this IP (clean login is suspicious)
        prior_fails = df[
            (df["username"] == user)
            & (df["source_ip"] == ip)
            & (df["status"] == "fail")
            & (df["timestamp"] >= ts - lookback)
            & (df["timestamp"] < ts)
        ]
        is_clean = prior_fails.empty

        if is_clean:
            patterns.append("new_ip_offhours_clean_login")

        # Signal 3: MFA bypassed for MFA-enrolled user
        if "mfa_status" in df.columns:
            if has_mfa_history.get(user, False) and row.get("mfa_status") == "none":
                patterns.append("mfa_bypassed_offhours")

        if patterns:
            results.append({
                "username":    user,
                "source_ip":   ip,
                "timestamp":   ts,
                "country":     row["country"],
                "hour":        row["hour"],
                "ato_pattern": "; ".join(patterns),
                "is_new_ip":   is_new_ip,
                "is_clean":    is_clean,
            })

    return pd.DataFrame(results)
