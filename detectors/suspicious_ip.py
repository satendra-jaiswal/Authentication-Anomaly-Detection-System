"""
suspicious_ip.py

Detects logins from high-risk or sanctioned countries / IP ranges.

What is Threat Intelligence (TI)?
    In real SOC environments, analysts subscribe to threat-intel feeds that
    maintain lists of known-bad IP addresses, autonomous systems (AS numbers),
    and geographic regions that are:
        - Sources of high attack volume (e.g., Tor exit nodes)
        - State-sponsored threat actor infrastructure
        - Sanctioned countries under export control laws
        - Commercial VPN/proxy services used to hide identity

    Examples of real TI feeds:
        - AbuseIPDB (community-reported bad IPs)
        - Shodan (internet-exposed services)
        - CISA Known Exploited Vulnerabilities
        - Emerging Threats (Proofpoint)
        - VirusTotal (IP reputation)

This detector:
    Simulates TI-based detection using a configurable list of suspicious
    countries (from config.yaml). In a production system this would
    query live IP reputation APIs or a local GeoIP database.

Detection logic:
    Flag any login event where the 'country' field matches an entry in
    the suspicious_countries list from config.yaml.

    Additional severity boost: logins from suspicious IPs that SUCCEED
    are more critical than failed attempts (attacker has valid credentials).

MITRE ATT&CK: T1078 - Valid Accounts
              T1090 - Proxy (using VPN/Tor to mask origin)
"""

from typing import List

import pandas as pd


def detect_suspicious_ip(
    df: pd.DataFrame,
    suspicious_countries: List[str] = None,
) -> pd.DataFrame:
    """
    Detect logins originating from high-risk or sanctioned locations.

    Args:
        df: DataFrame with columns
            [timestamp, username, source_ip, country, status, ...]
        suspicious_countries: list of country names considered high-risk.
            Loaded from config.yaml in production. Defaults to a built-in
            list if not provided.

    Returns:
        DataFrame of flagged events with columns:
            [username, source_ip, country, timestamp, status,
             risk_reason, is_successful]
    """
    if suspicious_countries is None:
        # Default built-in list — overridden by config.yaml in production
        suspicious_countries = [
            "North Korea",
            "Iran",
            "Belarus",
            "Syria",
            "Cuba",
        ]

    if not suspicious_countries or df.empty:
        return pd.DataFrame()

    # Normalize to set for O(1) lookup
    suspicious_set = set(c.strip().lower() for c in suspicious_countries)

    # Case-insensitive country match
    flagged = df[
        df["country"].str.strip().str.lower().isin(suspicious_set)
    ].copy()

    if flagged.empty:
        return pd.DataFrame()

    flagged["risk_reason"] = flagged["country"].apply(
        lambda c: f"Login from high-risk country: {c}"
    )
    flagged["is_successful"] = flagged["status"] == "success"

    return flagged[[
        "username", "source_ip", "country", "timestamp",
        "status", "risk_reason", "is_successful",
    ]]
