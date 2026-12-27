"""
web_app.py - Flask web backend for PhishGuard's custom HTML/CSS/JS frontend.

Run with:
    python web_app.py
Then open:
    http://127.0.0.1:5000

Reuses the exact same ML model and Layer 2/3 security guards as app.py (Streamlit).
"""

import json
from pathlib import Path

from flask import Flask, jsonify, render_template, request
import joblib
import pandas as pd

from domain_check import check_domain
from page_check import check_webpage
from risk import calculate_risk
from url_features import FEATURE_NAMES, extract_features, normalize_url

BASE_DIR = Path(__file__).parent
MODEL_PATH = BASE_DIR / "models" / "phishguard_model.joblib"
METRICS_PATH = BASE_DIR / "models" / "metrics.json"

app = Flask(__name__)

_model_bundle = None


def get_model_bundle():
    """Load the saved scikit-learn model bundle once and reuse it."""
    global _model_bundle
    if _model_bundle is None and MODEL_PATH.exists():
        _model_bundle = joblib.load(MODEL_PATH)
    return _model_bundle


def predict_phishing_probability(bundle, raw_url: str) -> tuple[float, dict]:
    """Extract the 10 lexical features and return (phishing_probability, features)."""
    features = extract_features(raw_url)
    row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES)
    model = bundle["model"]
    # Dataset convention: label 0 = phishing, label 1 = legitimate.
    phish_idx = list(model.classes_).index(0)
    phishing_prob = float(model.predict_proba(row)[0][phish_idx])
    return phishing_prob, features


@app.route("/")
def index():
    """Serve the main PhishGuard HTML interface."""
    return render_template("index.html")


@app.route("/api/metrics", methods=["GET"])
def api_metrics():
    """Return real saved training metrics and bias stats for the UI."""
    if not METRICS_PATH.exists():
        return jsonify({"error": "metrics.json not found. Run train.py first."}), 404
    data = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    return jsonify(data)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    """
    Analyze a URL using Layer 1 (URL ML) and optionally Layers 2 & 3.
    Expects JSON: { "url": "...", "use_layer2": true, "use_layer3": true }
    """
    bundle = get_model_bundle()
    if bundle is None:
        return (
            jsonify({"error": "Trained model not found. Please run `python train.py` first."}),
            500,
        )

    payload = request.get_json(silent=True) or {}
    raw_url = (payload.get("url") or "").strip()
    if not raw_url:
        return jsonify({"error": "Please enter a URL to analyze."}), 400

    use_layer2 = bool(payload.get("use_layer2", True))
    use_layer3 = bool(payload.get("use_layer3", True))

    phish_prob, url_feats = predict_phishing_probability(bundle, raw_url)
    domain_result = check_domain(raw_url) if use_layer2 else None
    page_result = check_webpage(raw_url) if use_layer3 else None

    risk = calculate_risk(
        phishing_probability=phish_prob,
        domain_result=domain_result,
        page_result=page_result,
        use_layer2=use_layer2,
        use_layer3=use_layer3,
    )

    return jsonify(
        {
            "input_url": raw_url,
            "normalized_url": normalize_url(raw_url),
            "model_name": bundle.get("model_name", "Unknown"),
            "phishing_probability": round(phish_prob, 4),
            "risk": risk,
            "url_features": url_feats,
            "domain_check": domain_result,
            "page_check": page_result,
        }
    )


if __name__ == "__main__":
    # Bind to localhost only for safety during local demos.
    app.run(host="127.0.0.1", port=5000, debug=False)
