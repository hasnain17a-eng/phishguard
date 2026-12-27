"""
page_check.py - Layer 3: Safe raw HTML inspection (no browser, no JavaScript).

Security controls:
- Only http:// and https:// URLs are allowed.
- Every hop (including redirects) is validated to block private/local/reserved IPs.
- Strict timeout and maximum response size limit (512 KB by default).
- Only raw HTML is parsed with BeautifulSoup; no scripts are ever executed.
"""

from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup
import requests

from domain_check import validate_safe_url
from url_features import get_registrable_domain

# Small, explainable list of frequently spoofed brands and their official domain keywords.
BRAND_DOMAINS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "google.co.uk", "youtube.com", "gmail.com"],
    "apple": ["apple.com", "icloud.com"],
    "microsoft": ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.in", "amazon.de"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "netflix": ["netflix.com"],
    "linkedin": ["linkedin.com"],
    "github": ["github.com"],
    "dropbox": ["dropbox.com"],
    "whatsapp": ["whatsapp.com"],
    "chase": ["chase.com"],
    "bank of america": ["bankofamerica.com"],
    "wellsfargo": ["wellsfargo.com"],
    "citibank": ["citi.com", "citibank.com"],
}

MAX_RESPONSE_BYTES = 512 * 1024  # 512 KB
REQUEST_TIMEOUT = 6              # seconds
MAX_REDIRECTS = 5


def fetch_raw_html(
    raw_url: str,
    max_redirects: int = MAX_REDIRECTS,
    timeout: int = REQUEST_TIMEOUT,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict:
    """
    Safely fetch raw HTML with manual redirect validation and size/time limits.
    Returns dict with keys: status ('ok'|'unknown'), html, final_url, status_code, redirects, error.
    """
    current_url = raw_url
    redirects_followed = 0
    headers = {"User-Agent": "PhishGuard-Academic-Scanner/1.0"}

    for _ in range(max_redirects + 1):
        is_safe, safe_url, error, _ = validate_safe_url(current_url)
        if not is_safe:
            return {
                "status": "unknown",
                "html": None,
                "final_url": safe_url or current_url,
                "status_code": None,
                "redirects": redirects_followed,
                "error": f"Security check blocked URL: {error}",
            }

        try:
            response = requests.get(
                safe_url,
                headers=headers,
                stream=True,
                allow_redirects=False,
                timeout=timeout,
            )
        except requests.RequestException as exc:
            return {
                "status": "unknown",
                "html": None,
                "final_url": safe_url,
                "status_code": None,
                "redirects": redirects_followed,
                "error": f"Network fetch failed: {exc}",
            }

        # Manually handle redirects so EVERY redirect target is re-validated.
        if response.status_code in (301, 302, 303, 307, 308):
            location = response.headers.get("Location")
            response.close()
            if not location:
                return {
                    "status": "unknown",
                    "html": None,
                    "final_url": safe_url,
                    "status_code": response.status_code,
                    "redirects": redirects_followed,
                    "error": "Redirect response missing Location header.",
                }
            redirects_followed += 1
            if redirects_followed > max_redirects:
                return {
                    "status": "unknown",
                    "html": None,
                    "final_url": safe_url,
                    "status_code": response.status_code,
                    "redirects": redirects_followed - 1,
                    "error": f"Exceeded maximum redirects ({max_redirects}).",
                }
            current_url = urljoin(safe_url, location)
            continue

        try:
            content_type = (response.headers.get("Content-Type") or "").lower()
            if content_type and "html" not in content_type and "text/plain" not in content_type:
                return {
                    "status": "unknown",
                    "html": None,
                    "final_url": safe_url,
                    "status_code": response.status_code,
                    "redirects": redirects_followed,
                    "error": f"Non-HTML content type skipped: {content_type}",
                }

            chunks = []
            total_bytes = 0
            truncated = False
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    allowed = max_bytes - (total_bytes - len(chunk))
                    if allowed > 0:
                        chunks.append(chunk[:allowed])
                    truncated = True
                    break
                chunks.append(chunk)

            raw_bytes = b"".join(chunks)
            encoding = response.encoding or "utf-8"
            html = raw_bytes.decode(encoding, errors="replace")

            return {
                "status": "ok",
                "html": html,
                "final_url": safe_url,
                "status_code": response.status_code,
                "redirects": redirects_followed,
                "truncated": truncated,
                "error": None,
            }
        finally:
            response.close()

    return {
        "status": "unknown",
        "html": None,
        "final_url": current_url,
        "status_code": None,
        "redirects": redirects_followed,
        "error": f"Exceeded maximum redirects ({max_redirects}).",
    }


def analyze_html(html: str, page_url: str) -> dict:
    """
    Inspect raw HTML (without executing JS) for three phishing indicators:
    1. Password input fields (<input type="password">)
    2. Forms posting to a different registrable domain
    3. Brand names mentioned in the page title/text that do not match the page domain
    """
    soup = BeautifulSoup(html or "", "html.parser")
    page_host = (urlsplit(page_url).hostname or "").lower()
    page_base_domain = get_registrable_domain(page_host)

    # 1. Password fields
    password_inputs = soup.find_all(
        "input",
        attrs={"type": lambda val: isinstance(val, str) and val.lower() == "password"},
    )
    has_password_field = len(password_inputs) > 0

    # 2. Cross-domain form actions
    external_form_actions = []
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if not action or action.startswith("#") or action.lower().startswith("javascript:"):
            continue
        resolved_action = urljoin(page_url, action)
        action_host = (urlsplit(resolved_action).hostname or "").lower()
        action_base = get_registrable_domain(action_host)
        if action_base and page_base_domain and action_base != page_base_domain:
            external_form_actions.append(resolved_action)

    # 3. Mismatched brand names (focus on <title> and heading text for low false positives)
    title_text = soup.title.get_text(" ", strip=True).lower() if soup.title else ""
    heading_text = " ".join(
        tag.get_text(" ", strip=True).lower() for tag in soup.find_all(["h1", "h2"])
    )
    combined_text = f"{title_text} {heading_text}"

    brand_mismatches = []
    for brand, official_domains in BRAND_DOMAINS.items():
        if brand in combined_text:
            matches_official = any(
                page_base_domain == official or page_base_domain.endswith("." + official)
                for official in official_domains
            )
            if not matches_official:
                brand_mismatches.append(brand)

    return {
        "has_password_field": has_password_field,
        "password_field_count": len(password_inputs),
        "external_form_actions": external_form_actions,
        "brand_mismatches": brand_mismatches,
        "page_title": soup.title.get_text(" ", strip=True) if soup.title else "",
    }


def check_webpage(raw_url: str) -> dict:
    """
    Run Layer 3 safely: fetch raw HTML, then analyze it for phishing indicators.
    """
    fetch_result = fetch_raw_html(raw_url)
    if fetch_result["status"] != "ok":
        return {
            "status": "unknown",
            "final_url": fetch_result.get("final_url"),
            "status_code": fetch_result.get("status_code"),
            "redirects": fetch_result.get("redirects", 0),
            "has_password_field": None,
            "external_form_actions": [],
            "brand_mismatches": [],
            "page_title": "",
            "error": fetch_result.get("error"),
        }

    analysis = analyze_html(fetch_result["html"], fetch_result["final_url"])
    return {
        "status": "ok",
        "final_url": fetch_result["final_url"],
        "status_code": fetch_result["status_code"],
        "redirects": fetch_result["redirects"],
        "truncated": fetch_result.get("truncated", False),
        **analysis,
        "error": None,
    }
