# PhishGuard: AI-Based Phishing URL Detection System

PhishGuard is a 3-layer phishing URL detection project built for a **BSCS Programming for AI** course. It keeps every component simple, commented, safe, and easy to explain in a viva.

> **Disclaimer:** No automated check can guarantee that a link is safe. PhishGuard highlights phishing indicators and reports checks that could not run (`unknown`).

## How It Works (3 Layers)

1. **Layer 1 — URL ML Model (`url_features.py`, `train.py`)**
   - Strips scheme (`http://`/`https://`) and leading `www.` before extracting 10 lexical features: URL length, domain length, dots, hyphens, digits, symbols, `@`, subdomain count, IP-as-host, and suspicious keywords.
   - Splits train/test by registrable domain (`GroupShuffleSplit`) so no domain appears in both sets.
   - Trains **Logistic Regression** and **Random Forest** on the UCI PhiUSIIL dataset (`URL` and `label` columns only; `0` = phishing, `1` = legitimate) and saves the better model.

2. **Layer 2 — Domain & SSL Check (`domain_check.py`)**
   - Looks up domain age via `python-whois` (with timeout).
   - Verifies the SSL/TLS certificate using Python's standard `ssl` module.
   - Returns `"unknown"` cleanly on timeout, error, or blocked host.

3. **Layer 3 — Raw HTML Inspection (`page_check.py`)**
   - Fetches **raw HTML only** (no browser, no JavaScript execution).
   - Detects password input fields (`<input type="password">`), forms posting to a different registrable domain, and brand-name mismatches in the page title/headings vs. domain.

4. **Risk Engine & App (`risk.py`, `app.py`)**
   - Combines all layers into a transparent **0–100 risk score**:
     - `0–34`: **Low risk**
     - `35–64`: **Suspicious**
     - `65–100`: **High risk**
   - Streamlit UI displays score, verdict, reasons, skipped/unknown checks, and layer breakdowns.

## Security Safeguards

- Never opens dataset or phishing URLs in a browser and never runs JavaScript.
- Allows only `http://` and `https://` schemes (blocks `file://`, `ftp://`, `javascript:`, etc.).
- Resolves hostnames and blocks private, loopback, link-local, multicast, reserved, and unspecified IP addresses.
- Disables automatic redirects and manually re-validates **every** redirect target.
- Enforces strict network timeouts (`6s` HTTP/SSL, `8s` WHOIS) and a `512 KB` response size limit.

## Project Structure

```text
PISHGUARD/
├── data/                       # Downloaded UCI PhiUSIIL dataset CSV
├── models/                     # Saved best model, metrics.json, layer_comparison.json
├── tests/                      # Offline pytest suite
│   ├── test_url_features.py
│   ├── test_security_and_layers.py
│   └── test_risk.py
├── url_features.py             # URL normalization & 10 lexical features
├── train.py                    # Dataset download, bias audit, training & saving
├── domain_check.py             # Layer 2 (WHOIS + SSL) & shared SSRF/URL guards
├── page_check.py               # Layer 3 (safe raw HTML inspection)
├── risk.py                     # 0-100 rule-based risk scorer
├── app.py                      # Streamlit web application
├── evaluate_layers.py          # Compare Layer 1 only vs Layer 1+2+3
├── requirements.txt            # Python dependencies
├── README.md                   # This file
└── REPORT.md                   # Real results, bias audit & layer comparison
```

## Setup & How to Run (Windows PowerShell)

1. **Create and activate the virtual environment** (already created if you used the setup):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Train the model** (downloads UCI dataset into `data/` if missing, saves best model to `models/`):
   ```powershell
   .\.venv\Scripts\python.exe train.py
   ```

3. **Run unit & security tests** (offline, mocked):
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```

4. **Launch the Custom HTML/CSS/JS Frontend (Flask)**:
   ```powershell
   .\.venv\Scripts\python.exe web_app.py
   ```
   Then open `http://127.0.0.1:5000` in your browser.

5. **Or launch the Streamlit app**:
   ```powershell
   .\.venv\Scripts\streamlit.exe run app.py
   ```
