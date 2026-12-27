"""
url_features.py - URL normalization and hand-crafted feature extraction for PhishGuard.

Important design choice (bias reduction):
- We remove the scheme (http://, https://) and leading "www." BEFORE computing
  features so the ML model cannot cheat by simply checking whether a URL starts
  with "https://www." (a common shortcut in phishing datasets).
"""

import ipaddress
import re
from urllib.parse import urlsplit

# Common two-part public suffixes so subdomain counting stays reasonably accurate
# without adding extra third-party dependencies.
TWO_PART_TLDS = {
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in",
    "com.pk", "org.pk", "edu.pk", "gov.pk", "net.pk",
    "com.br", "co.jp", "co.nz", "co.za", "com.cn",
}

# Keywords commonly seen in phishing URLs (matched case-insensitively).
SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "account", "update", "secure", "banking",
    "password", "confirm", "wallet", "paypal", "ebay", "amazon", "apple",
    "microsoft", "netflix", "suspended", "unlock", "billing", "support",
    "urgent", "bonus", "free", "click", "submit", "webscr", "auth",
    "security", "recovery", "credential", "validate",
]

# Exact ordered list of features used by train.py, risk.py, and app.py.
FEATURE_NAMES = [
    "url_length",
    "domain_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "symbol_count",
    "has_at",
    "subdomain_count",
    "is_ip",
    "suspicious_word_count",
]


def _ensure_parseable(raw_url: str) -> str:
    """Trim whitespace and temporarily add a scheme if missing so urlsplit works."""
    url = (raw_url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        return "http://" + url
    return url


def extract_domain(raw_url: str) -> str:
    """
    Return the lowercase hostname without scheme, port, path, or leading 'www.'.
    Example: 'https://www.Example.COM:8080/login?a=1' -> 'example.com'
    """
    parseable = _ensure_parseable(raw_url)
    if not parseable:
        return ""
    try:
        parts = urlsplit(parseable)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""

    if host.startswith("www."):
        host = host[4:]
    return host


def get_registrable_domain(hostname: str) -> str:
    """
    Extract the approximate registrable (base) domain from a hostname.
    Example: 'login.secure.example.com' -> 'example.com'
             'mail.uni.edu.pk' -> 'uni.edu.pk'
    """
    host = (hostname or "").lower().strip().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or is_ip_address(host):
        return host

    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return host

    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def normalize_url(raw_url: str) -> str:
    """
    Strip scheme (http://, https://, etc.) and leading 'www.' before feature extraction.
    Example: 'https://www.example.com/login?id=2' -> 'example.com/login?id=2'
    """
    url = (raw_url or "").strip()
    if not url:
        return ""

    # Remove any leading scheme such as http:// or https://
    url = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", "", url)

    # Remove leading www. (case-insensitive)
    url = re.sub(r"^www\.", "", url, flags=re.IGNORECASE)

    # Remove a trailing slash on bare hostnames so 'example.com/' == 'example.com'
    # This avoids leaking homepage slash bias from the dataset.
    if url.endswith("/") and url.count("/") == 1:
        url = url[:-1]

    return url


def is_ip_address(host: str) -> bool:
    """Return True if the host is a valid IPv4 or IPv6 address."""
    if not host:
        return False
    # Remove IPv6 brackets if present
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def count_subdomains(host: str) -> int:
    """
    Count how many subdomain labels appear before the registrable domain.
    Examples:
      'example.com'             -> 0
      'login.example.com'       -> 1
      'a.b.login.example.com'   -> 3
      '192.168.1.1'             -> 0 (IP addresses have no subdomains)
    """
    if not host or is_ip_address(host):
        return 0
    labels = [part for part in host.split(".") if part]
    if len(labels) <= 2:
        return 0
    last_two = ".".join(labels[-2:])
    if last_two in TWO_PART_TLDS:
        return max(0, len(labels) - 3)
    return max(0, len(labels) - 2)


def extract_features(raw_url: str) -> dict:
    """
    Compute the 10 lexical URL features from a raw URL string.
    Returns a dictionary keyed by FEATURE_NAMES.
    """
    norm = normalize_url(raw_url)
    norm_lower = norm.lower()
    domain = extract_domain(raw_url)

    # Count special symbols (anything that is not a letter, digit, dot, or hyphen).
    symbol_count = sum(
        1 for ch in norm if not ch.isalnum() and ch not in (".", "-")
    )

    suspicious_word_count = sum(
        1 for word in SUSPICIOUS_WORDS if word in norm_lower
    )

    return {
        "url_length": len(norm),
        "domain_length": len(domain),
        "dot_count": norm.count("."),
        "hyphen_count": norm.count("-"),
        "digit_count": sum(1 for ch in norm if ch.isdigit()),
        "symbol_count": symbol_count,
        "has_at": 1 if "@" in norm else 0,
        "subdomain_count": count_subdomains(domain),
        "is_ip": 1 if is_ip_address(domain) else 0,
        "suspicious_word_count": suspicious_word_count,
    }


def extract_feature_list(raw_url: str) -> list:
    """Return feature values as a list ordered strictly by FEATURE_NAMES."""
    feats = extract_features(raw_url)
    return [feats[name] for name in FEATURE_NAMES]
