"""Unit tests for risk.py scoring and explanation rules."""

from risk import calculate_risk, classify_score


def test_classify_score_boundaries():
    assert classify_score(0) == "Low risk"
    assert classify_score(34) == "Low risk"
    assert classify_score(35) == "Suspicious"
    assert classify_score(64) == "Suspicious"
    assert classify_score(65) == "High risk"
    assert classify_score(100) == "High risk"


def test_low_risk_never_guarantees_safety():
    result = calculate_risk(
        phishing_probability=0.05,
        domain_result={
            "whois": {"status": "ok", "age_days": 1000},
            "ssl": {"status": "ok", "is_valid": True},
        },
        page_result={
            "status": "ok",
            "has_password_field": False,
            "external_form_actions": [],
            "brand_mismatches": [],
        },
    )
    assert result["label"] == "Low risk"
    assert result["score"] == 0
    assert result["trust_adjustment"] == -20
    assert "guaranteed safe" not in result["disclaimer"].lower()


def test_established_domain_reduces_deep_link_false_positive():
    # Simulates a legitimate login deep-link like instagram.com/accounts/login/?hl=en
    result = calculate_risk(
        phishing_probability=0.99,
        domain_result={
            "whois": {"status": "ok", "age_days": 5000},
            "ssl": {"status": "ok", "is_valid": True},
        },
        page_result={
            "status": "ok",
            "has_password_field": False,
            "external_form_actions": [],
            "brand_mismatches": [],
        },
    )
    assert result["trust_adjustment"] == -30
    assert result["score"] == 29
    assert result["label"] == "Low risk"


def test_no_trust_reduction_when_spoofing_detected():
    # Even on an old domain with valid SSL, brand mismatch blocks the trust bonus.
    result = calculate_risk(
        phishing_probability=0.90,
        domain_result={
            "whois": {"status": "ok", "age_days": 4000},
            "ssl": {"status": "ok", "is_valid": True},
        },
        page_result={
            "status": "ok",
            "has_password_field": True,
            "password_field_count": 1,
            "external_form_actions": ["https://evil.example/post"],
            "brand_mismatches": ["paypal"],
        },
    )
    assert result["trust_adjustment"] == 0
    assert result["score"] == 79
    assert result["label"] == "High risk"


def test_layers_2_and_3_can_elevate_suspicious_url_to_high_risk():
    # URL model alone is moderate (0.50 -> 30 pts, Low risk)
    without_layers = calculate_risk(
        phishing_probability=0.50,
        use_layer2=False,
        use_layer3=False,
    )
    assert without_layers["score"] == 30
    assert without_layers["label"] == "Low risk"

    # With new domain (+15), invalid SSL (+10 -> capped at 20),
    # password field (+8), external form (+12), brand mismatch (+12 -> capped at 25):
    # Total = 30 + 20 + 25 = 75 (High risk)
    with_layers = calculate_risk(
        phishing_probability=0.50,
        domain_result={
            "whois": {"status": "ok", "age_days": 5},
            "ssl": {"status": "invalid", "error": "self-signed"},
        },
        page_result={
            "status": "ok",
            "has_password_field": True,
            "password_field_count": 1,
            "external_form_actions": ["https://evil.example/post"],
            "brand_mismatches": ["paypal"],
        },
        use_layer2=True,
        use_layer3=True,
    )
    assert with_layers["score"] == 75
    assert with_layers["label"] == "High risk"
    assert len(with_layers["reasons"]) >= 5


def test_unknown_checks_are_reported():
    result = calculate_risk(
        phishing_probability=0.20,
        domain_result={
            "whois": {"status": "unknown", "error": "timeout"},
            "ssl": {"status": "unknown", "error": "refused"},
        },
        page_result={"status": "unknown", "error": "connection reset"},
    )
    assert len(result["skipped_checks"]) == 3
