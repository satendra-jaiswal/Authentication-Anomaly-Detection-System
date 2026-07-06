"""
test_off_hours.py

Tests for the off-hours login detector.

Key scenarios covered:
  - Normal window (0 to 5) correctly flags hours 0-5
  - Hours outside the window (6, 9, 22) are NOT flagged (no false positives)
  - Cross-midnight window (22 to 5) correctly flags both 22/23 AND 0-5
  - Only 'success' status events are flagged, not failures
"""

import pandas as pd
from datetime import datetime

from detectors.off_hours import detect_off_hours


def make_df(rows):
    """Helper: build a DataFrame with the required schema from a list of rows."""
    return pd.DataFrame(
        rows,
        columns=["timestamp", "username", "source_ip", "country", "status"],
    )


class TestNormalWindow:
    """Tests for a same-day off-hours window (e.g. 0 to 5)."""

    def test_flags_hours_inside_window(self):
        """Hours 0-5 should all be flagged."""
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=h), "alice", "1.2.3.4", "USA", "success"]
            for h in [0, 1, 2, 3, 4, 5]
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=0, end_hour=5)
        assert len(result) == 6
        assert set(result["hour"].tolist()) == {0, 1, 2, 3, 4, 5}

    def test_no_false_positives_outside_window(self):
        """Hours 6, 9, 14, 22, 23 should NOT be flagged with a 0-5 window."""
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=h), "bob", "1.2.3.4", "USA", "success"]
            for h in [6, 9, 14, 22, 23]
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=0, end_hour=5)
        assert result.empty

    def test_only_success_events_flagged(self):
        """Failed logins during off-hours should NOT be flagged."""
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=2), "alice", "1.2.3.4", "USA", "fail"],    # fail — skip
            [base.replace(hour=2), "alice", "1.2.3.4", "USA", "success"], # success — flag
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=0, end_hour=5)
        assert len(result) == 1
        assert result.iloc[0]["username"] == "alice"


class TestCrossMidnightWindow:
    """
    Tests for cross-midnight windows (e.g. start_hour=22, end_hour=5).

    This is the bug that existed before the fix:
    The old code used AND logic: hour >= 22 AND hour <= 5
    No hour satisfies both conditions simultaneously → returned empty results.

    The fix uses OR logic for cross-midnight: hour >= 22 OR hour <= 5
    """

    def test_flags_late_night_hours(self):
        """Hours 22 and 23 should be flagged in a 22-to-5 window."""
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=h), "carol", "1.2.3.4", "USA", "success"]
            for h in [22, 23]
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=22, end_hour=5)
        assert len(result) == 2
        assert set(result["hour"].tolist()) == {22, 23}

    def test_flags_early_morning_hours(self):
        """Hours 0-5 should be flagged in a 22-to-5 window."""
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=h), "dave", "1.2.3.4", "USA", "success"]
            for h in [0, 1, 2, 3, 4, 5]
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=22, end_hour=5)
        assert len(result) == 6

    def test_cross_midnight_no_false_positives(self):
        """Hours 6-21 should NOT be flagged in a 22-to-5 window."""
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=h), "erin", "1.2.3.4", "USA", "success"]
            for h in [6, 9, 12, 15, 18, 21]
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=22, end_hour=5)
        assert result.empty, f"Expected no flags, got hours: {result['hour'].tolist()}"

    def test_cross_midnight_returns_empty_before_fix(self):
        """
        This test documents the pre-fix behaviour.
        The bug: hour >= 22 AND hour <= 5 always returns False.
        The fix: hour >= 22 OR hour <= 5
        This test passes ONLY with the fixed code.
        """
        base = datetime(2026, 1, 1)
        rows = [
            [base.replace(hour=23), "frank", "1.2.3.4", "USA", "success"],
            [base.replace(hour=1),  "frank", "1.2.3.4", "USA", "success"],
        ]
        df = make_df(rows)
        result = detect_off_hours(df, start_hour=22, end_hour=5)
        # Both hours 23 and 1 should be caught
        assert len(result) == 2, (
            "Cross-midnight window bug! "
            "Got 0 results instead of 2. "
            "Check if OR logic is used for wrap-around windows."
        )
