"""
evaluate_layers.py - Compare PhishGuard scores WITHOUT Layers 2 & 3 vs WITH Layers 2 & 3.

Safety note:
- Only run this script on benign or instructor-approved URLs.
- It uses domain_check.py and page_check.py, which block private/local IPs,
  re-check redirects, limit size/time, and never execute JavaScript.
"""

import json
from pathlib import Path

import joblib
import pandas as pd

from domain_check import check_domain
from page_check import check_webpage
from risk import calculate_risk
from url_features import FEATURE_NAMES, extract_features

BASE_DIR = Path(__file__).parent
MODEL_PATH = BASE_DIR / "models" / "phishguard_model.joblib"
OUTPUT_PATH = BASE_DIR / "models" / "layer_comparison.json"

# Small set of well-known, safe public URLs for safe live verification of Layers 2 & 3.
DEFAULT_URLS = [
    "https://example.com",
    "https://www.python.org",
    "https://github.com/login",
    "https://www.wikipedia.org",
    "https://httpbin.org/html",
]


def predict_phishing_probability(bundle, raw_url: str) -> float:
    feats = extract_features(raw_url)
    row = pd.DataFrame([[feats[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES)
    model = bundle["model"]
    phish_idx = list(model.classes_).index(0)
    return float(model.predict_proba(row)[0][phish_idx])


def main():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model not found at {MODEL_PATH}. Run train.py first.")

    bundle = joblib.load(MODEL_PATH)
    results = []

    for url in DEFAULT_URLS:
        print(f"[INFO] Scanning: {url}")
        phish_prob = predict_phishing_probability(bundle, url)
        domain_result = check_domain(url)
        page_result = check_webpage(url)

        only_l1 = calculate_risk(
            phishing_probability=phish_prob,
            domain_result=None,
            page_result=None,
            use_layer2=False,
            use_layer3=False,
        )
        all_layers = calculate_risk(
            phishing_probability=phish_prob,
            domain_result=domain_result,
            page_result=page_result,
            use_layer2=True,
            use_layer3=True,
        )

        entry = {
            "url": url,
            "url_model_phishing_prob": round(phish_prob, 4),
            "layer1_only_score": only_l1["score"],
            "layer1_only_label": only_l1["label"],
            "with_l2_l3_score": all_layers["score"],
            "with_l2_l3_label": all_layers["label"],
            "layer_scores": all_layers["layer_scores"],
            "whois_status": domain_result["whois"]["status"],
            "whois_age_days": domain_result["whois"]["age_days"],
            "ssl_status": domain_result["ssl"]["status"],
            "page_status": page_result["status"],
            "has_password_field": page_result.get("has_password_field"),
            "external_form_count": len(page_result.get("external_form_actions") or []),
            "brand_mismatches": page_result.get("brand_mismatches") or [],
            "reasons": all_layers["reasons"],
            "skipped_checks": all_layers["skipped_checks"],
        }
        results.append(entry)
        print(
            f"  L1 only: {only_l1['score']:3d} ({only_l1['label']}) | "
            f"L1+L2+L3: {all_layers['score']:3d} ({all_layers['label']}) | "
            f"WHOIS={entry['whois_status']} (age={entry['whois_age_days']}), "
            f"SSL={entry['ssl_status']}, HTML={entry['page_status']}"
        )

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\n[INFO] Saved layer comparison to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
