"""
train.py - Download the UCI PhiUSIIL Phishing URL dataset, audit dataset bias,
extract URL features (with scheme & 'www.' removed), perform a domain-grouped
train/test split, train Logistic Regression and Random Forest, and save the best model.

Label convention in PhiUSIIL:
    1 = legitimate
    0 = phishing  (this is our positive class for precision/recall/F1)
"""

import io
import json
from pathlib import Path
import sys
import zipfile

import joblib
import numpy as np
import pandas as pd
import requests
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from url_features import (
    FEATURE_NAMES,
    extract_domain,
    extract_features,
    get_registrable_domain,
    normalize_url,
)

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
CSV_NAME = "PhiUSIIL_Phishing_URL_Dataset.csv"
UCI_ZIP_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"


def find_dataset_csv() -> Path | None:
    """Return the first matching PhiUSIIL CSV file inside data/, if present."""
    if not DATA_DIR.exists():
        return None
    direct = DATA_DIR / CSV_NAME
    if direct.exists():
        return direct
    matches = sorted(DATA_DIR.rglob("*.csv"))
    return matches[0] if matches else None


def download_dataset() -> Path:
    """Download and extract the UCI PhiUSIIL dataset zip into data/."""
    existing = find_dataset_csv()
    if existing is not None:
        print(f"[INFO] Found existing dataset CSV: {existing}")
        return existing

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[INFO] Downloading dataset from UCI: {UCI_ZIP_URL}")
    try:
        response = requests.get(UCI_ZIP_URL, timeout=120)
        response.raise_for_status()
    except requests.RequestException as exc:
        print(
            f"\n[ERROR] Automatic download failed: {exc}\n"
            f"Please manually download the dataset from:\n"
            f"  https://archive.ics.uci.edu/dataset/967/phiusiil-phishing-url-dataset\n"
            f"and place the CSV inside: {DATA_DIR}\n"
        )
        sys.exit(1)

    with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
        zf.extractall(DATA_DIR)

    csv_path = find_dataset_csv()
    if csv_path is None:
        print(f"[ERROR] Downloaded archive did not contain a CSV file in {DATA_DIR}.")
        sys.exit(1)

    print(f"[INFO] Extracted dataset CSV to: {csv_path}")
    return csv_path


def compute_bias_report(df: pd.DataFrame) -> dict:
    """
    Measure common URL-dataset shortcuts/biases separately for legitimate (1)
    and phishing (0) URLs.
    """
    report = {}
    for label_val, name in [(1, "legitimate"), (0, "phishing")]:
        subset = df[df["label"] == label_val]["URL"].astype(str)
        total = len(subset)
        if total == 0:
            continue

        lower_s = subset.str.strip().str.lower()
        starts_https = (lower_s.str.startswith("https://")).mean() * 100
        starts_www_after_scheme = lower_s.str.match(r"^https?://www\.").mean() * 100
        starts_https_www = lower_s.str.startswith("https://www.").mean() * 100

        # Bare homepage check after stripping scheme and 'www.': no '/' left
        norm_s = subset.map(normalize_url)
        is_homepage = (~norm_s.str.contains("/", regex=False)).mean() * 100

        # Top 5 TLDs
        tlds = (
            df[df["label"] == label_val]["domain"]
            .astype(str)
            .apply(lambda d: d.split(".")[-1] if "." in d else "(none)")
            .value_counts()
            .head(5)
            .to_dict()
        )

        report[name] = {
            "count": int(total),
            "pct_https": round(float(starts_https), 2),
            "pct_www": round(float(starts_www_after_scheme), 2),
            "pct_https_www": round(float(starts_https_www), 2),
            "pct_homepage_no_path": round(float(is_homepage), 2),
            "top_5_tlds": {k: int(v) for k, v in tlds.items()},
        }
    return report


def evaluate_model(name: str, model, X_test: pd.DataFrame, y_test: pd.Series) -> dict:
    """Evaluate a fitted classifier with phishing (label=0) as the positive class."""
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, pos_label=0, zero_division=0)
    rec = recall_score(y_test, y_pred, pos_label=0, zero_division=0)
    f1 = f1_score(y_test, y_pred, pos_label=0, zero_division=0)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

    print(f"\n=== {name} ===")
    print(f"Accuracy:            {acc:.4f}")
    print(f"Phishing Precision:  {prec:.4f}  (label=0)")
    print(f"Phishing Recall:     {rec:.4f}  (label=0)")
    print(f"Phishing F1:         {f1:.4f}  (label=0)")
    print("Confusion Matrix (rows=actual [0=phish, 1=legit], cols=pred [0=phish, 1=legit]):")
    print(cm)

    return {
        "accuracy": round(float(acc), 4),
        "precision_phishing": round(float(prec), 4),
        "recall_phishing": round(float(rec), 4),
        "f1_phishing": round(float(f1), 4),
        "confusion_matrix_labels_0_1": cm.tolist(),
    }


def main():
    csv_path = download_dataset()

    print("[INFO] Loading ONLY 'URL' and 'label' columns...")
    df = pd.read_csv(csv_path, usecols=["URL", "label"])
    initial_rows = len(df)

    df = df.dropna(subset=["URL", "label"]).copy()
    df["URL"] = df["URL"].astype(str).str.strip()
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["URL"]).reset_index(drop=True)
    print(f"[INFO] Rows loaded: {initial_rows:,} -> After dropna & dedup: {len(df):,}")

    # Extract domain & group key so no domain leaks across train and test.
    print("[INFO] Extracting domains and checking dataset bias...")
    df["domain"] = df["URL"].map(extract_domain)
    df["group_domain"] = df["domain"].map(get_registrable_domain)

    bias_report = compute_bias_report(df)
    print("\n--- Dataset Bias Audit (RAW URLs before stripping scheme/www.) ---")
    for cls_name, stats in bias_report.items():
        print(
            f"  {cls_name:10s} (n={stats['count']:,}): "
            f"https={stats['pct_https']}%, "
            f"www={stats['pct_www']}%, "
            f"https+www={stats['pct_https_www']}%, "
            f"homepage(no path)={stats['pct_homepage_no_path']}%"
        )
        print(f"    Top 5 TLDs: {stats['top_5_tlds']}")

    # Compute our 10 URL features on scheme-stripped, www.-stripped URLs.
    print("\n[INFO] Computing 10 hand-crafted URL features...")
    feature_dicts = [extract_features(u) for u in df["URL"]]
    X = pd.DataFrame(feature_dicts, columns=FEATURE_NAMES)
    y = df["label"]
    groups = df["group_domain"]

    # Domain-grouped 80/20 split: each registrable domain is in ONLY train or test.
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups=groups))

    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

    train_domains = set(groups.iloc[train_idx])
    test_domains = set(groups.iloc[test_idx])
    domain_overlap = len(train_domains & test_domains)

    print(
        f"[INFO] Domain-grouped split complete: "
        f"train={len(X_train):,} rows ({len(train_domains):,} domains), "
        f"test={len(X_test):,} rows ({len(test_domains):,} domains), "
        f"overlap={domain_overlap} domains"
    )
    print(
        f"[INFO] Class balance — Train: phishing={(y_train == 0).sum():,}, legit={(y_train == 1).sum():,} | "
        f"Test: phishing={(y_test == 0).sum():,}, legit={(y_test == 1).sum():,}"
    )

    # Model 1: Logistic Regression (scaled features)
    lr_model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, random_state=42)),
    ])
    print("\n[INFO] Training Logistic Regression...")
    lr_model.fit(X_train, y_train)
    lr_metrics = evaluate_model("Logistic Regression", lr_model, X_test, y_test)

    # Model 2: Random Forest
    rf_model = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )
    print("\n[INFO] Training Random Forest...")
    rf_model.fit(X_train, y_train)
    rf_metrics = evaluate_model("Random Forest", rf_model, X_test, y_test)

    # Pick the better model using phishing-class F1 score.
    models_results = {
        "Logistic Regression": lr_metrics,
        "Random Forest": rf_metrics,
    }
    if rf_metrics["f1_phishing"] >= lr_metrics["f1_phishing"]:
        best_name = "Random Forest"
        best_model = rf_model
    else:
        best_name = "Logistic Regression"
        best_model = lr_model

    # Print feature importances if Random Forest won, or coefficients if LR won.
    feature_importance = {}
    if best_name == "Random Forest":
        feature_importance = {
            name: round(float(val), 4)
            for name, val in sorted(
                zip(FEATURE_NAMES, best_model.feature_importances_),
                key=lambda item: item[1],
                reverse=True,
            )
        }
    else:
        coefs = best_model.named_steps["clf"].coef_[0]
        feature_importance = {
            name: round(float(val), 4)
            for name, val in sorted(
                zip(FEATURE_NAMES, np.abs(coefs)),
                key=lambda item: item[1],
                reverse=True,
            )
        }

    print(f"\n[INFO] Best model: {best_name} (Phishing F1 = {models_results[best_name]['f1_phishing']:.4f})")
    print("[INFO] Top feature importances:", feature_importance)

    # Save best model and metrics JSON.
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    model_path = MODELS_DIR / "phishguard_model.joblib"
    metrics_path = MODELS_DIR / "metrics.json"

    joblib.dump(
        {
            "model_name": best_name,
            "model": best_model,
            "feature_names": FEATURE_NAMES,
            "label_map": {0: "phishing", 1: "legitimate"},
        },
        model_path,
    )

    summary = {
        "dataset_rows_raw": int(initial_rows),
        "dataset_rows_clean": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "train_unique_domains": int(len(train_domains)),
        "test_unique_domains": int(len(test_domains)),
        "domain_overlap": int(domain_overlap),
        "train_phishing_count": int((y_train == 0).sum()),
        "train_legitimate_count": int((y_train == 1).sum()),
        "test_phishing_count": int((y_test == 0).sum()),
        "test_legitimate_count": int((y_test == 1).sum()),
        "features": FEATURE_NAMES,
        "bias_report": bias_report,
        "models": models_results,
        "best_model_name": best_name,
        "feature_importance": feature_importance,
    }
    metrics_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"[INFO] Saved best model to: {model_path}")
    print(f"[INFO] Saved metrics report to: {metrics_path}")


if __name__ == "__main__":
    main()
