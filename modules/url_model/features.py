"""Lexical / host-based feature extraction for URL phishing detection."""
from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse, parse_qsl

import pandas as pd
import tldextract

# Offline extractor: uses the bundled public-suffix snapshot, no network calls or disk cache locks.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_WORDS = [
    "login", "signin", "verify", "update", "secure", "account", "banking",
    "confirm", "password", "wallet", "support", "billing", "suspend", "unlock",
    "alert", "invoice", "recover", "authenticate", "webscr", "ebayisapi",
]
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc",
}
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link",
    "work", "rest", "country", "support", "icu", "cam", "monster",
}
BRANDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "facebook", "netflix",
    "instagram", "whatsapp", "linkedin", "dropbox", "adobe", "dhl", "fedex",
    "chase", "wellsfargo", "bankofamerica", "hdfc", "icici", "sbi", "paytm",
]
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.I)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _normalize(url: str) -> str:
    url = str(url).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def _reg(ext) -> str:
    # newer tldextract renamed registered_domain
    return getattr(ext, "top_domain_under_public_suffix", None) or ext.registered_domain


def registered_domain(url: str) -> str:
    """e.g. 'login.paypal.com' -> 'paypal.com'. Used for group-aware splits."""
    ext = _EXTRACT(_normalize(url))
    return _reg(ext) or ext.domain or urlparse(_normalize(url)).netloc


def extract_features(url: str) -> dict:
    raw = str(url).strip()
    url = _normalize(raw)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    ext = _EXTRACT(url)

    subdomain_parts = [p for p in ext.subdomain.split(".") if p]
    reg_domain = _reg(ext).lower()
    domain_label = ext.domain.lower()
    non_domain_part = (ext.subdomain + "/" + path + "?" + query).lower()
    lower_url = url.lower()

    n_digits = sum(c.isdigit() for c in url)
    n_letters = sum(c.isalpha() for c in url)
    n_special = len(url) - n_digits - n_letters

    return {
        # length
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "domain_length": len(domain_label),
        # character counts
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_at": url.count("@"),
        "num_question": url.count("?"),
        "num_equals": url.count("="),
        "num_ampersand": url.count("&"),
        "num_percent": url.count("%"),
        "num_digits": n_digits,
        "digit_ratio": n_digits / max(len(url), 1),
        "letter_ratio": n_letters / max(len(url), 1),
        "special_ratio": n_special / max(len(url), 1),
        "host_digit_ratio": sum(c.isdigit() for c in host) / max(len(host), 1),
        "host_hyphens": host.count("-"),
        # structure
        "has_ip_host": int(bool(_IP_RE.match(host)) or bool(_HEX_IP_RE.match(host))),
        "uses_https": int(parsed.scheme == "https"),
        "has_port": int(parsed.port is not None and parsed.port not in (80, 443)),
        "num_subdomains": len(subdomain_parts),
        "tld_length": len(ext.suffix),
        "suspicious_tld": int(ext.suffix.split(".")[-1] in SUSPICIOUS_TLDS),
        "is_shortener": int(reg_domain in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "double_slash_in_path": int("//" in path),
        "path_depth": len([p for p in path.split("/") if p]),
        "num_query_params": len(parse_qsl(query)),
        "has_embedded_url": int(bool(re.search(r"https?(://|%3a%2f%2f)", path + "?" + query, re.I))),
        "at_before_host": int("@" in parsed.netloc),
        # semantic
        "suspicious_word_count": sum(w in lower_url for w in SUSPICIOUS_WORDS),
        "suspicious_word_in_host": int(any(w in host for w in SUSPICIOUS_WORDS)),
        # brand name appears but it is NOT the real registered domain
        "brand_in_subdomain_or_path": int(
            any(b in non_domain_part for b in BRANDS)
            and not any(b == domain_label for b in BRANDS)
        ),
        "brand_in_domain_with_extras": int(
            any(b in domain_label and b != domain_label for b in BRANDS)
        ),
        # randomness
        "url_entropy": _entropy(url),
        "host_entropy": _entropy(host),
        "path_entropy": _entropy(path),
        "longest_token_len": max((len(t) for t in re.split(r"\W+", url) if t), default=0),
    }


def build_feature_frame(urls) -> pd.DataFrame:
    return pd.DataFrame([extract_features(u) for u in urls])


FEATURE_NAMES = list(extract_features("http://example.com/").keys())
