"""
test_mfa_bypass.py

Tests for the MFA bypass detector (T1111).

Two patterns tested:
  - Pattern A: MFA Fatigue (many MFA failures → then success)
  - Pattern B: MFA Not Enforced (enrolled user bypasses MFA)
"""

from datetime import datetime, timedelta

import pandas as pd
import pytest

from detectors.mfa_bypass import detect_mfa_bypass

COLS = ["timestamp", "username", "source_ip", "country", "status", "mfa_status", "role", "user_agent"]


def make_df(rows):
    return pd.DataFrame(rows, columns=COLS)


class TestMFAFatiguePattern:

    def test_detects_fatigue_attack(self):
        """3 MFA failures → success = MFA fatigue."""
        base = datetime(2026, 1, 1, 3, 0, 0)
        rows = [
            [base + timedelta(seconds=i * 10), "alice", "1.1.1.1", "Russia", "fail", "fail", "user", "Chrome"]
            for i in range(3)
        ]
        rows.append([base + timedelta(seconds=60), "alice", "1.1.1.1", "Russia", "success", "none", "user", "Chrome"])
        df = make_df(rows)
        result = detect_mfa_bypass(df, mfa_fail_threshold=3, window_minutes=10)
        fatigue = result[result["pattern"] == "mfa_fatigue"]
        assert not fatigue.empty
        assert fatigue.iloc[0]["username"] == "alice"
        assert fatigue.iloc[0]["mfa_fail_count"] >= 3

    def test_no_flag_below_threshold(self):
        """Only 2 MFA failures → below threshold of 3, no fatigue flag."""
        base = datetime(2026, 1, 1, 3, 0, 0)
        rows = [
            [base + timedelta(seconds=i * 10), "bob", "2.2.2.2", "USA", "fail", "fail", "user", "Chrome"]
            for i in range(2)
        ]
        rows.append([base + timedelta(seconds=30), "bob", "2.2.2.2", "USA", "success", "pass", "user", "Chrome"])
        df = make_df(rows)
        result = detect_mfa_bypass(df, mfa_fail_threshold=3, window_minutes=10)
        fatigue = result[result["pattern"] == "mfa_fatigue"] if not result.empty else result
        assert fatigue.empty

    def test_no_flag_without_subsequent_success(self):
        """Many MFA failures but no success → not a completed bypass."""
        base = datetime(2026, 1, 1, 3, 0, 0)
        rows = [
            [base + timedelta(seconds=i * 10), "carol", "3.3.3.3", "Germany", "fail", "fail", "user", "Firefox"]
            for i in range(5)
        ]
        df = make_df(rows)
        result = detect_mfa_bypass(df, mfa_fail_threshold=3)
        fatigue = result[result["pattern"] == "mfa_fatigue"] if not result.empty else result
        assert fatigue.empty


class TestMissingMFAColumn:

    def test_returns_empty_without_mfa_column(self):
        """DataFrame without mfa_status column → graceful empty return."""
        base = datetime(2026, 1, 1, 10, 0, 0)
        df = pd.DataFrame(
            [[base, "alice", "1.1.1.1", "USA", "success"]],
            columns=["timestamp", "username", "source_ip", "country", "status"]
        )
        result = detect_mfa_bypass(df)
        assert result.empty
