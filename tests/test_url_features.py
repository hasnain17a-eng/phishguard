"""Unit tests for url_features.py."""

from url_features import (
    FEATURE_NAMES,
    count_subdomains,
    extract_domain,
    extract_features,
    get_registrable_domain,
    is_ip_address,
    normalize_url,
)


def test_normalize_url_strips_scheme_and_www():
    assert normalize_url("https://www.Example.com/login?a=1") == "Example.com/login?a=1"
    assert normalize_url("http://www.example.com/") == "example.com"
    assert normalize_url("https://example.com/") == "example.com"
    assert normalize_url("example.com/path") == "example.com/path"


def test_extract_domain():
    assert extract_domain("https://www.Example.COM:8080/path?x=1") == "example.com"
    assert extract_domain("http://login.secure.bank.co.uk/verify") == "login.secure.bank.co.uk"
    assert extract_domain("http://192.168.1.5/admin") == "192.168.1.5"


def test_get_registrable_domain():
    assert get_registrable_domain("login.secure.example.com") == "example.com"
    assert get_registrable_domain("www.example.com") == "example.com"
    assert get_registrable_domain("mail.university.edu.pk") == "university.edu.pk"
    assert get_registrable_domain("127.0.0.1") == "127.0.0.1"


def test_is_ip_address():
    assert is_ip_address("192.168.0.1") is True
    assert is_ip_address("8.8.8.8") is True
    assert is_ip_address("example.com") is False
    assert is_ip_address("") is False


def test_count_subdomains():
    assert count_subdomains("example.com") == 0
    assert count_subdomains("login.example.com") == 1
    assert count_subdomains("a.b.c.example.com") == 3
    assert count_subdomains("portal.uni.edu.pk") == 1
    assert count_subdomains("10.0.0.1") == 0


def test_extract_features_values_and_keys():
    url = "https://www.login-paypal.example.com/verify@account?id=123"
    feats = extract_features(url)

    assert list(feats.keys()) == FEATURE_NAMES
    assert feats["has_at"] == 1
    assert feats["is_ip"] == 0
    assert feats["hyphen_count"] == 1
    assert feats["digit_count"] == 3
    assert feats["subdomain_count"] == 1
    assert feats["suspicious_word_count"] >= 3  # login, paypal, verify, account
    assert feats["url_length"] == len(normalize_url(url))


def test_extract_features_ignores_scheme_and_www_bias():
    f1 = extract_features("https://www.example.com")
    f2 = extract_features("http://example.com/")
    f3 = extract_features("example.com")
    assert f1 == f2 == f3
