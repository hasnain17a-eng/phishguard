# PhishGuard Evaluation & Bias Report

## 1. Dataset Summary

- **Source:** UCI PhiUSIIL Phishing URL Dataset (ID 967)
- **Columns used:** `URL` and `label` only (all features computed from scratch in `url_features.py`)
- **Labels:** `1` = legitimate, `0` = phishing (positive class for precision/recall/F1)
- **Rows loaded:** `235,795`
- **Rows after dropping missing/duplicate URLs:** `235,370`
  - Legitimate (`label=1`): `134,850`
  - Phishing (`label=0`): `100,520`

## 2. Dataset Bias Audit (Before & After Normalization)

### Raw URL Bias (measured by `train.py`)

| Class | Count | Starts with `https://` | Starts with `www.` | Starts with `https://www.` | Bare homepage (no path) | Top 5 TLDs |
|---|---:|---:|---:|---:|---:|---|
| Legitimate (`1`) | 134,850 | **100.0%** | **100.0%** | **100.0%** | **100.0%** | `com` (68,785), `org` (16,524), `uk` (6,073), `net` (3,998), `de` (3,310) |
| Phishing (`0`) | 100,520 | 48.63% | 41.5% | 2.43% | 71.64% | `com` (43,608), `app` (6,327), `co` (4,950), `io` (3,742), `net` (3,078) |

### What We Removed
1. **Removed scheme (`http://`, `https://`) and leading `www.`** before computing any URL feature, so the model cannot rely on the `https://www.` shortcut (which alone separates 100% of legitimate URLs from 97.57% of phishing URLs in the raw dataset).
2. **Domain-grouped train/test split (`GroupShuffleSplit`, 80/20, `random_state=42`):**
   - Train: `189,688` URLs (`135,088` unique registrable domains) — phishing: `81,695`, legitimate: `107,993`
   - Test: `45,682` URLs (`33,773` unique registrable domains) — phishing: `18,825`, legitimate: `26,857`
   - **Domain overlap between train and test:** `0`

### Remaining Bias Observed
- **Homepage / path bias:** In PhiUSIIL, **100.0%** of legitimate URLs are bare homepages with no path, while **28.36%** of phishing URLs have a path. Because `/` is counted in `symbol_count` and adds to `url_length`, URLs with paths on legitimate domains (such as `https://github.com/login` and `https://httpbin.org/html`) can still be over-flagged by the URL model.
- **TLD skew:** Newer TLDs such as `.app`, `.co`, and `.io` are more heavily represented among phishing URLs in this dataset.
- **No `https://` vs `http://` signal in Layer 1:** Removing scheme eliminates shortcut bias, but also means Layer 1 does not see missing HTTPS; that responsibility is handled by Layer 2's SSL check.

## 3. Layer 1 Model Results (Domain-Grouped Held-Out Test Set)

Target was **90% precision and 90% recall** on the phishing class (`label=0`).

| Model | Accuracy | Phishing Precision | Phishing Recall | Phishing F1 | Saved? |
|---|---:|---:|---:|---:|---|
| Logistic Regression (scaled) | 84.05% | **92.80%** | 66.46% | 77.45% | No |
| **Random Forest** | **84.79%** | **93.31%** | **67.96%** | **78.65%** | **Yes** |

### Confusion Matrices (`rows = actual [0=phishing, 1=legit]`, `cols = predicted [0=phishing, 1=legit]`)

**Logistic Regression**
```text
[[12511,  6314],
 [  970, 25887]]
```

**Random Forest (Saved Model)**
```text
[[12794,  6031],
 [  917, 25940]]
```

### Feature Importances (Random Forest)

| Feature | Importance |
|---|---:|
| `url_length` | 0.2744 |
| `digit_count` | 0.2355 |
| `subdomain_count` | 0.1772 |
| `symbol_count` | 0.1075 |
| `dot_count` | 0.0953 |
| `domain_length` | 0.0700 |
| `hyphen_count` | 0.0260 |
| `suspicious_word_count` | 0.0137 |
| `has_at` | 0.0002 |
| `is_ip` | 0.0002 |

### Why Phishing Recall Is 67.96% (Below the 90% Target)
- Once we stripped `https://` and `www.` and prevented domain leakage, **71.64% of phishing URLs in PhiUSIIL are also bare homepages** with no path. Short phishing homepages look lexically similar to legitimate homepages when using only 10 URL features.
- Phishing **precision met the target (93.31% ≥ 90%)**, meaning when Layer 1 flags a URL as phishing, it is usually right on the held-out test set.
- Rather than re-introducing the `https://www.` shortcut to artificially inflate scores, we report this honest limitation and pair Layer 1 with Layers 2 and 3.

## 4. Layer Comparison: Without vs. With Layers 2 & 3

> **Safety note:** No live phishing URLs or dataset URLs were fetched or opened in a browser. The live comparison below ran via `evaluate_layers.py` on 5 safe public URLs. You can replace or extend `DEFAULT_URLS` with instructor-approved recent URLs to re-run the comparison.

| URL | URL Model P(phishing) | Layer 1 Only | With Layers 2 & 3 | WHOIS Age (days) | SSL Status | HTML Status | Notes |
|---|---:|---:|---:|---:|---|---|---|
| `https://example.com` | 0.2383 | 14 (`Low risk`) | 24 (`Low risk`) | 11,458 | `invalid` | `ok` | Local SSL store raised `unable to get local issuer certificate` (+10 pts). |
| `https://www.python.org` | 0.2292 | 14 (`Low risk`) | 14 (`Low risk`) | 11,598 | `ok` | `ok` | Old domain, valid SSL, no HTML flags. |
| `https://github.com/login` | 0.9920 | 60 (`Suspicious`) | 68 (`High risk`) | 7,018 | `ok` | `ok` | Password field (+8 pts) + path/homepage bias in Layer 1 falsely elevated score. |
| `https://www.wikipedia.org` | 0.1969 | 12 (`Low risk`) | 12 (`Low risk`) | 9,479 | `ok` | `ok` | Old domain, valid SSL, no HTML flags. |
| `https://httpbin.org/html` | 0.9795 | 59 (`Suspicious`) | 59 (`Suspicious`) | 5,676 | `ok` | `ok` | Path/homepage bias in Layer 1 falsely flagged a benign non-homepage URL. |

### Key Takeaways from This Comparison
1. **Path/homepage bias causes real false positives in Layer 1:** Both `https://github.com/login` and `https://httpbin.org/html` are well-known legitimate domains (19 and 15.5 years old with valid SSL), yet Layer 1 scored them `0.992` and `0.9795` because legitimate URLs in PhiUSIIL are 100% bare homepages.
2. **Layer 2 & 3 add real signals:** Layer 3 detected the real password input field on `github.com/login` (+8 pts), and Layer 2 verified domain age (5,676–11,598 days) across all 5 domains.
3. **Future improvement:** To fix the false positives on legitimate non-homepage URLs, the dataset should include legitimate deep-link URLs (e.g., `/login`, `/about`, `/docs`) rather than only homepages.

## 5. Testing Summary

All 19 automated offline unit and security tests pass (`pytest -v`):
- `tests/test_url_features.py` (7 tests): normalization, domain/registrable domain parsing, IP detection, subdomain count, scheme/`www.` invariance.
- `tests/test_security_and_layers.py` (8 tests): private/loopback/link-local IP blocking, bad scheme blocking (`file://`, `ftp://`, `javascript:`), redirect-to-private-IP blocking, 512 KB truncation, password field, cross-domain form action, brand mismatch, and `unknown` fallback.
- `tests/test_risk.py` (4 tests): score boundaries, never guaranteeing safety, multi-layer risk escalation, and reporting unknown/skipped checks.
