import pandas as pd
from datetime import datetime, timedelta

from detectors.impossible_travel import detect_impossible_travel


def make_df(rows):
    return pd.DataFrame(rows, columns=["timestamp", "username", "source_ip", "country", "status"])


def test_detects_impossible_travel():
    start = datetime(2026, 1, 1, 10, 0, 0)
    rows = [
        [start, "carol", "1.1.1.1", "India", "success"],
        [start + timedelta(minutes=15), "carol", "2.2.2.2", "Russia", "success"],
    ]
    df = make_df(rows)
    result = detect_impossible_travel(df, max_minutes_between=60)
    assert not result.empty
    assert result.iloc[0]["from_country"] == "India"
    assert result.iloc[0]["to_country"] == "Russia"


def test_no_flag_for_plausible_travel_time():
    start = datetime(2026, 1, 1, 10, 0, 0)
    rows = [
        [start, "carol", "1.1.1.1", "India", "success"],
        [start + timedelta(hours=20), "carol", "2.2.2.2", "Russia", "success"],
    ]
    df = make_df(rows)
    result = detect_impossible_travel(df, max_minutes_between=60)
    assert result.empty
