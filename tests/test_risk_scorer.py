from engine.risk_scorer import compute_risk_score, classify_severity, score_and_classify

WEIGHTS = {
    "brute_force": 40,
    "impossible_travel": 50,
    "credential_stuffing": 45,
    "off_hours": 15,
    "new_device": 10,
}

THRESHOLDS = {"critical": 80, "high": 50, "medium": 20}


def test_compute_risk_score_single_detection():
    score = compute_risk_score(["brute_force"], WEIGHTS)
    assert score == 40


def test_compute_risk_score_combined_detections():
    score = compute_risk_score(["brute_force", "off_hours"], WEIGHTS)
    assert score == 55


def test_score_caps_at_100():
    score = compute_risk_score(
        ["brute_force", "impossible_travel", "credential_stuffing", "off_hours", "new_device"],
        WEIGHTS,
    )
    assert score == 100


def test_classify_severity_levels():
    assert classify_severity(85, THRESHOLDS) == "Critical"
    assert classify_severity(60, THRESHOLDS) == "High"
    assert classify_severity(25, THRESHOLDS) == "Medium"
    assert classify_severity(5, THRESHOLDS) == "Low"


def test_score_and_classify_combo():
    score, severity = score_and_classify(["impossible_travel", "off_hours"], WEIGHTS, THRESHOLDS)
    assert score == 65
    assert severity == "High"
