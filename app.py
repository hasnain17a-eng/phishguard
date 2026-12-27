"""
app.py - Streamlit interface for PhishGuard: AI-Based Phishing URL Detection System.

Run with:
    streamlit run app.py
"""

import json
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

from domain_check import check_domain
from page_check import check_webpage
from risk import SAFE_DISCLAIMER, calculate_risk
from url_features import FEATURE_NAMES, extract_features, normalize_url

BASE_DIR = Path(__file__).parent
MODEL_PATH = BASE_DIR / "models" / "phishguard_model.joblib"
METRICS_PATH = BASE_DIR / "models" / "metrics.json"


@st.cache_resource
def load_model_bundle():
    """Load the trained scikit-learn model bundle saved by train.py."""
    if not MODEL_PATH.exists():
        return None
    return joblib.load(MODEL_PATH)


def predict_phishing_probability(bundle, raw_url: str) -> tuple[float, dict]:
    """Extract URL features and return (phishing_probability, features_dict)."""
    features = extract_features(raw_url)
    row = pd.DataFrame([[features[name] for name in FEATURE_NAMES]], columns=FEATURE_NAMES)
    model = bundle["model"]
    # Dataset convention: label 0 = phishing, label 1 = legitimate.
    classes = list(model.classes_)
    phish_idx = classes.index(0)
    phishing_prob = float(model.predict_proba(row)[0][phish_idx])
    return phishing_prob, features


def main():
    st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="centered")

    st.title("🛡️ PhishGuard")
    st.subheader("AI-Based Phishing URL Detection System")
    st.caption(
        "BSCS Programming for AI Project — Combines URL ML analysis (Layer 1), "
        "WHOIS & SSL checks (Layer 2), and safe raw HTML inspection (Layer 3)."
    )

    bundle = load_model_bundle()
    if bundle is None:
        st.error(
            f"Trained model not found at `{MODEL_PATH}`. "
            "Please run `python train.py` first."
        )
        return

    with st.sidebar:
        st.header("Scan Options")
        use_layer2 = st.checkbox("Enable Layer 2 (WHOIS & SSL)", value=True)
        use_layer3 = st.checkbox("Enable Layer 3 (Raw HTML check)", value=True)
        st.divider()
        st.markdown(f"**Active URL model:** {bundle.get('model_name', 'Unknown')}")
        if METRICS_PATH.exists():
            metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
            best = metrics.get("best_model_name")
            if best and best in metrics.get("models", {}):
                m = metrics["models"][best]
                st.write(f"Accuracy: {m['accuracy']:.2%}")
                st.write(f"Phishing Precision: {m['precision_phishing']:.2%}")
                st.write(f"Phishing Recall: {m['recall_phishing']:.2%}")
                st.write(f"Phishing F1: {m['f1_phishing']:.2%}")

    raw_url = st.text_input(
        "Enter a URL to inspect",
        placeholder="https://example.com/login",
    )

    if st.button("Analyze URL", type="primary"):
        if not raw_url.strip():
            st.warning("Please enter a URL first.")
            return

        with st.spinner("Running PhishGuard checks..."):
            phish_prob, url_feats = predict_phishing_probability(bundle, raw_url)
            domain_result = check_domain(raw_url) if use_layer2 else None
            page_result = check_webpage(raw_url) if use_layer3 else None

            result = calculate_risk(
                phishing_probability=phish_prob,
                domain_result=domain_result,
                page_result=page_result,
                use_layer2=use_layer2,
                use_layer3=use_layer3,
            )

        # Headline score & verdict
        col1, col2 = st.columns(2)
        col1.metric("Risk Score", f"{result['score']} / 100")
        col2.metric("Verdict", result["label"])

        if result["label"] == "High risk":
            st.error("High risk: multiple strong phishing indicators were detected.")
        elif result["label"] == "Suspicious":
            st.warning("Suspicious: proceed carefully and double-check the domain.")
        else:
            st.info(
                "Low risk based on the checks that ran. "
                "This does NOT mean the link is guaranteed safe."
            )

        st.progress(result["score"] / 100)

        # Reasons
        st.markdown("### Why this score?")
        if result["reasons"]:
            for reason in result["reasons"]:
                st.markdown(f"- {reason}")
        else:
            st.write("No strong phishing indicators were triggered by the completed checks.")

        # Checks that could not run
        if result["skipped_checks"]:
            st.markdown("### Checks that could not run / unknown")
            for item in result["skipped_checks"]:
                st.markdown(f"- {item}")

        # Expandable layer breakdown
        with st.expander("Layer Score Breakdown & Details"):
            st.write("**Normalized URL (scheme & www. removed):**", normalize_url(raw_url))
            st.write("**Layer points:**", result["layer_scores"])

            st.write("**Layer 1 — URL Features**")
            st.json({"phishing_probability": round(phish_prob, 4), **url_feats})

            if domain_result is not None:
                st.write("**Layer 2 — Domain & SSL Check**")
                st.json(domain_result)

            if page_result is not None:
                st.write("**Layer 3 — Raw HTML Check**")
                st.json(page_result)

    st.divider()
    st.caption(f"⚠️ {SAFE_DISCLAIMER}")


if __name__ == "__main__":
    main()
