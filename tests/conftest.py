"""
tests/conftest.py

Shared fixtures for the Auth Anomaly Detector test suite.

conftest.py is a special pytest file. Any fixtures defined here are
automatically available to ALL test files in the same directory —
no import needed. This avoids duplicating helper code across test files.
"""

from datetime import datetime, timedelta

import pandas as pd
import pytest


# ── Schema helpers ─────────────────────────────────────────────────────────────

BASE_COLS = ["timestamp", "username", "source_ip", "country", "status"]
FULL_COLS = BASE_COLS + ["mfa_status", "role", "user_agent"]


def make_basic_df(rows: list) -> pd.DataFrame:
    """Build a DataFrame with the 5-column base schema."""
    return pd.DataFrame(rows, columns=BASE_COLS)


def make_full_df(rows: list) -> pd.DataFrame:
    """Build a DataFrame with the full 8-column schema (includes mfa, role, agent)."""
    return pd.DataFrame(rows, columns=FULL_COLS)


# ── Shared fixtures ────────────────────────────────────────────────────────────

@pytest.fixture
def base_time() -> datetime:
    """A fixed reference datetime for all tests — keeps tests deterministic."""
    return datetime(2026, 1, 15, 10, 0, 0)


@pytest.fixture
def brute_force_df(base_time) -> pd.DataFrame:
    """5 failed logins for 'alice' from one IP in 2 minutes — should trigger."""
    rows = [
        [base_time + timedelta(seconds=i * 20), "alice", "10.0.0.1", "USA", "fail"]
        for i in range(6)
    ]
    return make_basic_df(rows)


@pytest.fixture
def normal_df(base_time) -> pd.DataFrame:
    """Normal traffic: one login per hour, no anomalies."""
    rows = [
        [base_time + timedelta(hours=i), "bob", "10.0.0.2", "Germany", "success"]
        for i in range(5)
    ]
    return make_basic_df(rows)


@pytest.fixture
def impossible_travel_df(base_time) -> pd.DataFrame:
    """carol logs in from India, then Russia 15 minutes later."""
    return make_basic_df([
        [base_time,                          "carol", "1.1.1.1", "India",  "success"],
        [base_time + timedelta(minutes=15),  "carol", "2.2.2.2", "Russia", "success"],
    ])


@pytest.fixture
def mfa_bypass_df(base_time) -> pd.DataFrame:
    """3 MFA failures then success with mfa_status='none' — fatigue attack."""
    rows = [
        [base_time + timedelta(seconds=i * 10), "dave", "5.5.5.5", "USA", "fail", "fail", "user", "Chrome"]
        for i in range(3)
    ]
    rows.append([base_time + timedelta(seconds=60), "dave", "5.5.5.5", "USA", "success", "none", "user", "Chrome"])
    return make_full_df(rows)


@pytest.fixture
def priv_esc_df(base_time) -> pd.DataFrame:
    """erin has normal user logins, then admin login from a new IP."""
    rows = [
        [base_time + timedelta(hours=i), "erin", "9.9.9.9", "Germany", "success", "pass", "user", "Firefox"]
        for i in range(5)
    ]
    # Admin login from a brand new IP
    rows.append([base_time + timedelta(hours=10), "erin", "99.99.99.99", "Germany", "success", "pass", "admin", "Firefox"])
    return make_full_df(rows)
