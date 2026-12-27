"""
risk.py - Combine Layer 1 (URL ML), Layer 2 (Domain/SSL), and Layer 3 (Webpage HTML)
into a transparent 0-100 risk score with clear human-readable reasons.

Scoring rules (easy to explain in a viva):
- Layer 1 (URL ML model):   up to 60 points = round(phishing_probability * 60)
- Layer 2 (Domain & SSL):   +0 to +20 points for risk signals
    - Domain age < 30 days:   +15 points
    - Domain age 30-180 days: +8 points
    - SSL invalid/expired:    +10 points
- Layer 2 Trust Adjustment (reduces homepage/path bias on established sites):
    - Applied ONLY when WHOIS age >= 365 days, SSL is valid ('ok'),
      AND Layer 3 found NO external form actions and NO brand mismatches:
        - Age >= 1825 days (5+ years): -30 points
        - Age 365-1824 days (1-5 yrs): -20 points
- Layer 3 (Webpage HTML):   up to 25 points
    - Password field found:   +8 points
    - Cross-domain form:      +12 points
    - Brand name mismatch:    +12 points
- Total is clamped to [0, 100]:
    - 0  - 34: Low risk
    - 35 - 64: Suspicious
    - 65 - 100: High risk
"""

LOW_RISK_MAX = 34
SUSPICIOUS_MAX = 64

SAFE_DISCLAIMER = (
    "No automated check can guarantee that a link is safe. "
    "Always verify the sender and domain before entering credentials."
)


def classify_score(score: int) -> str:
    """Map a 0-100 score to one of the three PhishGuard risk levels."""
    if score <= LOW_RISK_MAX:
        return "Low risk"
    if score <= SUSPICIOUS_MAX:
        return "Suspicious"
    return "High risk"


def calculate_risk(
    phishing_probability: float | None,
    domain_result: dict | None = None,
    page_result: dict | None = None,
    use_layer2: bool = True,
    use_layer3: bool = True,
) -> dict:
    """
    Combine outputs from Layers 1, 2, and 3 into a final risk assessment dict.
    """
    reasons = []
    skipped_checks = []
    layer_scores = {"url_model": 0, "domain_check": 0, "page_check": 0}

    # --- Layer 1: URL ML model (0 - 60 pts) ---
    if phishing_probability is None:
        skipped_checks.append("Layer 1 (URL model): model output unavailable.")
    else:
        prob = max(0.0, min(1.0, float(phishing_probability)))
        url_pts = round(prob * 60)
        layer_scores["url_model"] = url_pts
        if prob >= 0.70:
            reasons.append(f"URL model strongly flags this link as phishing ({prob:.0%} probability).")
        elif prob >= 0.40:
            reasons.append(f"URL model sees suspicious URL patterns ({prob:.0%} phishing probability).")

    # --- Layer 2: Domain age & SSL (0 - 20 pts) ---
    if not use_layer2:
        skipped_checks.append("Layer 2 (Domain & SSL check): turned off by user.")
    elif domain_result is None:
        skipped_checks.append("Layer 2 (Domain & SSL check): did not run.")
    else:
        domain_pts = 0
        whois_info = domain_result.get("whois", {}) or {}
        ssl_info = domain_result.get("ssl", {}) or {}

        if whois_info.get("status") == "ok" and whois_info.get("age_days") is not None:
            age_days = whois_info["age_days"]
            if age_days < 30:
                domain_pts += 15
                reasons.append(f"Domain is very new ({age_days} days old).")
            elif age_days < 180:
                domain_pts += 8
                reasons.append(f"Domain is relatively new ({age_days} days old).")
        else:
            err = whois_info.get("error") or "WHOIS data unavailable"
            skipped_checks.append(f"WHOIS domain age: unknown ({err}).")

        if ssl_info.get("status") == "invalid":
            domain_pts += 10
            err = ssl_info.get("error") or "Certificate verification failed"
            reasons.append(f"SSL certificate issue detected ({err}).")
        elif ssl_info.get("status") != "ok":
            err = ssl_info.get("error") or "SSL data unavailable"
            skipped_checks.append(f"SSL certificate check: unknown ({err}).")

        layer_scores["domain_check"] = min(20, domain_pts)

    # --- Layer 3: Webpage HTML inspection (0 - 25 pts) ---
    if not use_layer3:
        skipped_checks.append("Layer 3 (Webpage HTML check): turned off by user.")
    elif page_result is None:
        skipped_checks.append("Layer 3 (Webpage HTML check): did not run.")
    elif page_result.get("status") != "ok":
        err = page_result.get("error") or "Could not fetch raw HTML"
        skipped_checks.append(f"Webpage HTML check: unknown ({err}).")
    else:
        page_pts = 0
        if page_result.get("has_password_field"):
            page_pts += 8
            count = page_result.get("password_field_count", 1)
            reasons.append(f"Page contains {count} password input field(s).")

        external_actions = page_result.get("external_form_actions") or []
        if external_actions:
            page_pts += 12
            reasons.append(
                f"Form submits data to a different domain ({external_actions[0]})."
            )

        brand_mismatches = page_result.get("brand_mismatches") or []
        if brand_mismatches:
            page_pts += 12
            brands = ", ".join(b.title() for b in brand_mismatches)
            reasons.append(f"Brand name mismatch detected on page ({brands}).")

        layer_scores["page_check"] = min(25, page_pts)

    # --- Layer 2 Trust Adjustment (balances PhiUSIIL homepage/path bias) ---
    # Only reduce risk when BOTH WHOIS age and SSL are verified AND Layer 3
    # did not find any spoofing indicators (external form / brand mismatch).
    trust_adjustment = 0
    if use_layer2 and domain_result is not None:
        whois_info = domain_result.get("whois", {}) or {}
        ssl_info = domain_result.get("ssl", {}) or {}
        age_days = whois_info.get("age_days")
        has_spoofing_flag = False
        if use_layer3 and page_result is not None and page_result.get("status") == "ok":
            has_spoofing_flag = bool(
                (page_result.get("external_form_actions") or [])
                or (page_result.get("brand_mismatches") or [])
            )

        if (
            whois_info.get("status") == "ok"
            and age_days is not None
            and ssl_info.get("status") == "ok"
            and not has_spoofing_flag
        ):
            if age_days >= 1825:
                trust_adjustment = -30
                years = age_days // 365
                reasons.append(
                    f"Established domain ({years}+ years old) with valid SSL and no spoofing signs (-30 risk pts)."
                )
            elif age_days >= 365:
                trust_adjustment = -20
                reasons.append(
                    f"Established domain ({age_days} days old) with valid SSL and no spoofing signs (-20 risk pts)."
                )

    raw_total = sum(layer_scores.values()) + trust_adjustment
    total_score = min(100, max(0, raw_total))
    label = classify_score(total_score)

    return {
        "score": total_score,
        "label": label,
        "reasons": reasons,
        "skipped_checks": skipped_checks,
        "layer_scores": layer_scores,
        "trust_adjustment": trust_adjustment,
        "disclaimer": SAFE_DISCLAIMER,
    }
