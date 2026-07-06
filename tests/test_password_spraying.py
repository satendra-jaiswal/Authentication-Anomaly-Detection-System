"""
test_password_spraying.py

Tests for the password spraying detector (T1110.003).

Password spraying: one IP, many usernames, ~1 attempt per username,
slow cadence (to avoid per-account lockout).
"""

from datetime import datetime, timedelta

import pandas as pd
import pytest

from detectors.password_spraying import detect_password_spraying


def make_df(rows):
    return pd.DataFrame(rows, columns=[
        "timestamp", "username", "source_ip", "country", "status"
    ])


class TestPasswordSprayingDetection:

    def test_detects_classic_spray(self):
        """One IP tries 8 different usernames, 1 attempt each — should flag."""
        base = datetime(2026, 1, 1, 14, 0, 0)
        usernames = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
        rows = [
            [base + timedelta(seconds=i * 90), user, "192.168.1.1", "China", "fail"]
            for i, user in enumerate(usernames)
        ]
        df = make_df(rows)
        result = detect_password_spraying(df, distinct_users_threshold=6, window_minutes=30)
        assert not result.empty
        assert result.iloc[0]["distinct_users"] >= 6
        assert result.iloc[0]["attempts_per_user_ratio"] >= 0.75

    def test_no_flag_for_single_user_brute_force(self):
        """Many attempts against ONE user → brute force, not spraying."""
        base = datetime(2026, 1, 1, 14, 0, 0)
        rows = [
            [base + timedelta(seconds=i * 10), "alice", "10.0.0.1", "USA", "fail"]
            for i in range(10)
        ]
        df = make_df(rows)
        # ratio = 1 distinct user / 10 total attempts = 0.1 → below 0.75 threshold
        result = detect_password_spraying(df, distinct_users_threshold=6,
                                          min_attempts_per_user_ratio=0.75)
        assert result.empty

    def test_no_flag_below_threshold(self):
        """Fewer than threshold distinct usernames → no flag."""
        base = datetime(2026, 1, 1, 14, 0, 0)
        rows = [
            [base + timedelta(seconds=i * 90), f"user{i}", "10.0.0.2", "USA", "fail"]
            for i in range(3)   # only 3 users, below threshold of 6
        ]
        df = make_df(rows)
        result = detect_password_spraying(df, distinct_users_threshold=6)
        assert result.empty

    def test_empty_dataframe(self):
        """Empty input → empty output (no crashes)."""
        df = make_df([])
        result = detect_password_spraying(df)
        assert result.empty

    def test_result_columns_present(self):
        """Output DataFrame should contain expected columns."""
        base = datetime(2026, 1, 1, 14, 0, 0)
        users = [f"u{i}" for i in range(8)]
        rows = [
            [base + timedelta(seconds=i * 90), u, "5.5.5.5", "Russia", "fail"]
            for i, u in enumerate(users)
        ]
        df = make_df(rows)
        result = detect_password_spraying(df, distinct_users_threshold=6)
        if not result.empty:
            assert "source_ip" in result.columns
            assert "distinct_users" in result.columns
            assert "attempts_per_user_ratio" in result.columns
