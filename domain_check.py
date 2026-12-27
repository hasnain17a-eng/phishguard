"""
domain_check.py - Layer 2: Domain age (WHOIS), SSL certificate check,
and shared SSRF / URL safety validation helpers.

Security rules enforced here (and reused by page_check.py):
- Only allow http:// and https:// schemes.
- Resolve the hostname to IP address(es) and block private, loopback,
  link-local, multicast, reserved, and unspecified IPs.
- Always use timeouts and return "unknown" cleanly on failure.
"""

from datetime import datetime, timezone
import ipaddress
import re
import socket
import ssl
import threading
from urllib.parse import urlsplit

try:
    import whois
except ImportError:  # pragma: no cover - fallback if python-whois is missing
    whois = None


def is_blocked_ip(ip_str: str) -> bool:
    """Return True if the IP is private, local, link-local, multicast, reserved, or unspecified."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def resolve_public_ips(hostname: str, port: int = 80) -> tuple[bool, list[str], str | None]:
    """
    Resolve hostname to IP addresses and ensure none of them are private/local/reserved.
    Returns (is_safe, ip_list, error_message).
    """
    if not hostname:
        return False, [], "Missing hostname."

    # Block obvious literal IP addresses without even hitting DNS.
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        if is_blocked_ip(hostname):
            return False, [], f"Blocked non-public IP address: {hostname}"
        return True, [hostname.strip("[]")], None
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, [], f"DNS lookup failed: {exc}"
    except Exception as exc:
        return False, [], f"Could not resolve hostname: {exc}"

    ips = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if ip_str not in ips:
            ips.append(ip_str)

    if not ips:
        return False, [], "Hostname did not resolve to any IP address."

    for ip_str in ips:
        if is_blocked_ip(ip_str):
            return False, [], f"Blocked non-public resolved IP: {ip_str}"

    return True, ips, None


def validate_safe_url(raw_url: str) -> tuple[bool, str, str | None, list[str]]:
    """
    Validate that a URL uses http/https and resolves only to public IP addresses.
    Returns (is_safe, normalized_url, error_message, resolved_ips).
    """
    url = (raw_url or "").strip()
    if not url:
        return False, "", "URL is empty.", []

    # Require explicit http or https scheme (block file://, ftp://, javascript:, data:, etc.).
    if "://" not in url:
        # Catch scheme-only URIs like 'javascript:alert(1)' or 'data:text/html,...'
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:", url) and not re.match(
            r"^[a-zA-Z0-9.\-]+:\d+(/|$)", url
        ):
            bad_scheme = url.split(":", 1)[0].lower()
            return (
                False,
                url,
                f"Blocked URL scheme '{bad_scheme}'. Only http and https are allowed.",
                [],
            )
        url = "https://" + url

    try:
        parts = urlsplit(url)
    except ValueError as exc:
        return False, url, f"Invalid URL format: {exc}", []

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return False, url, f"Blocked URL scheme '{scheme}'. Only http and https are allowed.", []

    hostname = parts.hostname
    if not hostname:
        return False, url, "URL is missing a valid hostname.", []

    try:
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        return False, url, f"Invalid port in URL: {exc}", []
    is_safe, ips, error = resolve_public_ips(hostname, port=port)
    if not is_safe:
        return False, url, error, []

    return True, url, None, ips


def _to_utc_datetime(value):
    """Extract the earliest UTC-aware datetime from a WHOIS creation_date value."""
    if value is None:
        return None
    if isinstance(value, list):
        valid = [v for v in value if isinstance(v, datetime)]
        if not valid:
            return None
        value = min(valid)
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def check_domain_age(hostname: str, timeout: int = 8) -> dict:
    """
    Look up domain creation date using WHOIS inside a thread with a strict timeout.
    Returns status='ok' with age_days, or status='unknown' on any failure.
    """
    if whois is None:
        return {
            "status": "unknown",
            "age_days": None,
            "creation_date": None,
            "error": "python-whois package is not installed.",
        }

    result_holder = {}
    error_holder = {}

    def _run_whois():
        try:
            result_holder["data"] = whois.whois(hostname)
        except Exception as exc:
            error_holder["error"] = str(exc)

    thread = threading.Thread(target=_run_whois, daemon=True)
    thread.start()
    thread.join(timeout=timeout)

    if thread.is_alive():
        return {
            "status": "unknown",
            "age_days": None,
            "creation_date": None,
            "error": f"WHOIS lookup timed out after {timeout}s.",
        }

    if "error" in error_holder:
        return {
            "status": "unknown",
            "age_days": None,
            "creation_date": None,
            "error": f"WHOIS lookup failed: {error_holder['error']}",
        }

    data = result_holder.get("data")
    if data is None:
        return {
            "status": "unknown",
            "age_days": None,
            "creation_date": None,
            "error": "WHOIS returned no data.",
        }

    created = _to_utc_datetime(getattr(data, "creation_date", None))
    if created is None:
        return {
            "status": "unknown",
            "age_days": None,
            "creation_date": None,
            "error": "WHOIS record did not include a creation date.",
        }

    now = datetime.now(timezone.utc)
    age_days = max(0, (now - created).days)
    return {
        "status": "ok",
        "age_days": age_days,
        "creation_date": created.strftime("%Y-%m-%d"),
        "error": None,
    }


def _extract_issuer_name(cert: dict) -> str:
    """Turn the nested SSL certificate issuer tuple into a readable string."""
    issuer = cert.get("issuer", ())
    parts = {}
    for item in issuer:
        for key, value in item:
            parts[key] = value
    return parts.get("organizationName") or parts.get("commonName") or "Unknown issuer"


def check_ssl_certificate(hostname: str, port: int = 443, timeout: int = 6) -> dict:
    """
    Verify the SSL/TLS certificate of a public hostname.
    Returns status='ok' (valid), 'invalid' (cert error), or 'unknown' (network failure).
    """
    is_safe, ips, error = resolve_public_ips(hostname, port=port)
    if not is_safe:
        return {
            "status": "unknown",
            "is_valid": None,
            "issuer": None,
            "expires": None,
            "days_until_expiry": None,
            "error": error,
        }

    context = ssl.create_default_context()
    try:
        with socket.create_connection((ips[0], port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {
            "status": "invalid",
            "is_valid": False,
            "issuer": None,
            "expires": None,
            "days_until_expiry": None,
            "error": f"SSL certificate verification failed: {exc}",
        }
    except (socket.timeout, TimeoutError):
        return {
            "status": "unknown",
            "is_valid": None,
            "issuer": None,
            "expires": None,
            "days_until_expiry": None,
            "error": f"SSL connection timed out after {timeout}s.",
        }
    except Exception as exc:
        return {
            "status": "unknown",
            "is_valid": None,
            "issuer": None,
            "expires": None,
            "days_until_expiry": None,
            "error": f"SSL check failed: {exc}",
        }

    if not cert:
        return {
            "status": "unknown",
            "is_valid": None,
            "issuer": None,
            "expires": None,
            "days_until_expiry": None,
            "error": "Server did not return a certificate.",
        }

    not_after_str = cert.get("notAfter")
    days_until_expiry = None
    expires_formatted = None
    if not_after_str:
        try:
            expires_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            days_until_expiry = (expires_dt - datetime.now(timezone.utc)).days
            expires_formatted = expires_dt.strftime("%Y-%m-%d")
        except ValueError:
            expires_formatted = not_after_str

    is_valid = True if days_until_expiry is None else days_until_expiry >= 0
    return {
        "status": "ok" if is_valid else "invalid",
        "is_valid": is_valid,
        "issuer": _extract_issuer_name(cert),
        "expires": expires_formatted,
        "days_until_expiry": days_until_expiry,
        "error": None if is_valid else "SSL certificate has expired.",
    }


def check_domain(raw_url: str) -> dict:
    """
    Run Layer 2 checks (WHOIS domain age + SSL certificate) safely on a URL.
    """
    is_safe, normalized_url, error, _ = validate_safe_url(raw_url)
    if not is_safe:
        unknown_block = {"status": "unknown", "error": error}
        return {
            "status": "unknown",
            "hostname": None,
            "whois": {**unknown_block, "age_days": None, "creation_date": None},
            "ssl": {
                **unknown_block,
                "is_valid": None,
                "issuer": None,
                "expires": None,
                "days_until_expiry": None,
            },
            "error": error,
        }

    hostname = (urlsplit(normalized_url).hostname or "").lower()
    whois_result = check_domain_age(hostname)
    ssl_result = check_ssl_certificate(hostname)

    overall_status = "ok"
    if whois_result["status"] == "unknown" and ssl_result["status"] == "unknown":
        overall_status = "unknown"

    return {
        "status": overall_status,
        "hostname": hostname,
        "whois": whois_result,
        "ssl": ssl_result,
        "error": None,
    }
