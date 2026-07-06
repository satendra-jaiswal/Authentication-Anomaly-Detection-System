"""
mfa_bypass.py

Detects MFA Bypass Indicators: patterns suggesting that multi-factor
authentication was circumvented, fatigue-attacked, or not enforced.

What is MFA?
    Multi-Factor Authentication requires TWO proofs of identity:
    something you KNOW (password) + something you HAVE (phone/token).
    Bypassing it is a critical escalation — it means the attacker has
    the password AND defeated the second factor.

Real-world MFA bypass techniques:
    1. MFA Fatigue (Push Bombing): attacker triggers many MFA push
       notifications hoping the victim approves one out of frustration.
    2. SIM Swapping: attacker takes over victim's phone number to
       intercept SMS OTP codes.
    3. AiTM Phishing: attacker proxies the real login page and captures
       the session token AFTER MFA is completed.
    4. MFA Not Enforced: some accounts have MFA disabled — attacker
       finds and exploits these gaps.

Detection patterns (all require 'mfa_status' column in logs):
    Pattern A — MFA Fatigue: ≥ 3 mfa_status='fail' events for the same
                user+IP within a short window, followed by success.
    Pattern B — MFA Not Enforced: successful login with mfa_status='none'
                for users who normally have MFA enabled.

MITRE ATT&CK: T1111 - Multi-Factor Authentication Interception
"""

from datetime import timedelta
from typing import List

import pandas as pd


def detect_mfa_bypass(
    df: pd.DataFrame,
    mfa_fail_threshold: int = 3,
    window_minutes: int = 10,
) -> pd.DataFrame:
    """
    Detect two MFA bypass patterns.

    Pattern A (MFA Fatigue / Push Bombing):
        Same user + IP has ≥ mfa_fail_threshold MFA failures in a window,
        followed by a successful login — suggests persistence until approved.

    Pattern B (MFA Not Enforced):
        A user who has MFA (mfa_status='pass') in their history later
        logs in successfully with mfa_status='none' — suggests MFA was
        disabled, bypassed, or a different code path was used.

    Args:
        df: DataFrame with columns
            [timestamp, username, source_ip, country, status, mfa_status, ...]
        mfa_fail_threshold: number of MFA failures before flagging
        window_minutes: time window (minutes) to look for the fail+success pattern

    Returns:
        DataFrame of flagged events with columns:
            [username, source_ip, pattern, window_start, mfa_fail_count,
             success_timestamp, country]
    """
    if "mfa_status" not in df.columns:
        return pd.DataFrame()

    results: List[dict] = []
    window = timedelta(minutes=window_minutes)

    # ── Pattern A: MFA Fatigue ────────────────────────────────────────────────
    for (user, ip), group in df.groupby(["username", "source_ip"]):
        group = group.sort_values("timestamp")
        mfa_fails = group[group["mfa_status"] == "fail"]["timestamp"].tolist()
        successes = group[
            (group["status"] == "success") & (group["mfa_status"] != "fail")
        ]["timestamp"].tolist()

        for fail_time in mfa_fails:
            # Count MFA failures within the window starting at this failure
            window_end_time = fail_time + window
            fails_in_window = [
                t for t in mfa_fails
                if fail_time <= t <= window_end_time
            ]
            if len(fails_in_window) < mfa_fail_threshold:
                continue

            # Check if there's a success AFTER the last failure in the window
            last_fail = max(fails_in_window)
            post_success = [t for t in successes if t > last_fail]
            if post_success:
                results.append({
                    "username":          user,
                    "source_ip":         ip,
                    "pattern":           "mfa_fatigue",
                    "window_start":      fail_time,
                    "mfa_fail_count":    len(fails_in_window),
                    "success_timestamp": min(post_success),
                    "country": group["country"].iloc[0],
                })
                break   # one flag per user+ip pair is enough

    # ── Pattern B: MFA Not Enforced ───────────────────────────────────────────
    for user, group in df.groupby("username"):
        group = group.sort_values("timestamp")
        total_logins   = len(group[group["status"] == "success"])
        mfa_pass_count = (group["mfa_status"] == "pass").sum()

        if total_logins == 0:
            continue

        # Only flag if the user has MFA active >= 80% of the time.
        # Users with low MFA adoption might just not be enrolled — not a bypass.
        mfa_rate = mfa_pass_count / total_logins
        if mfa_rate < 0.80:
            continue   # user doesn't reliably use MFA — not a bypass signal

        # Now flag only the sessions where MFA was absent (bypassed)
        bypassed = group[
            (group["status"] == "success") & (group["mfa_status"] == "none")
        ]
        for _, row in bypassed.iterrows():
            results.append({
                "username":          user,
                "source_ip":         row["source_ip"],
                "pattern":           "mfa_not_enforced",
                "window_start":      row["timestamp"],
                "mfa_fail_count":    0,
                "success_timestamp": row["timestamp"],
                "country":           row["country"],
            })


    return pd.DataFrame(results)
