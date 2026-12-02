"""URL inference. Uses the trained model if present, else a rule-based fallback."""
from __future__ import annotations

import os
import sys
from functools import lru_cache

import joblib
import pandas as pd

from ..common import squash
from .features import extract_features

DEFAULT_MODEL = "models/url_model.joblib"

# (condition, explanation, weight)
RULES = [
    (lambda f: f["has_ip_host"], "Uses an IP address instead of a domain name", 2.5),
    (lambda f: f["at_before_host"], "Contains '@' that can hide the real destination", 2.5),
    (lambda f: f["has_punycode"], "Uses punycode (possible lookalike characters)", 2.0),
    (lambda f: f["brand_in_subdomain_or_path"], "Mentions a well-known brand outside its real domain", 2.5),
    (lambda f: f["brand_in_domain_with_extras"], "Domain imitates a well-known brand name", 2.5),
    (lambda f: f["suspicious_tld"], "Uses a TLD frequently abused for phishing", 1.2),
    (lambda f: f["is_shortener"], "Link shortener hides the real destination", 1.2),
    (lambda f: f["num_subdomains"] >= 3, "Unusually many subdomains", 1.2),
    (lambda f: f["suspicious_word_count"] >= 2, "Several urgency/login keywords in the URL", 1.5),
    (lambda f: f["has_embedded_url"], "Another URL is embedded inside this URL", 1.5),
    (lambda f: not f["uses_https"], "Does not use HTTPS", 0.6),
    (lambda f: f["url_length"] > 100, "Very long URL", 0.8),
    (lambda f: f["host_hyphens"] >= 3, "Many hyphens in the domain", 1.0),
]


def _rule_hits(f):
    return [(t, w) for c, t, w in RULES if c(f)]


@lru_cache(maxsize=2)
def _load(path: str):
    return joblib.load(path) if os.path.exists(path) else None


def predict_url(url: str, model_path: str = DEFAULT_MODEL, threshold: float = 0.5) -> dict:
    feats = extract_features(url)
    hits = _rule_hits(feats)
    bundle = _load(model_path)
    if bundle:
        X = pd.DataFrame([feats])[bundle["features"]]
        prob, engine = float(bundle["model"].predict_proba(X)[0, 1]), "ml-model"
    else:
        prob, engine = squash(sum(w for _, w in hits)), "rules"
    return {
        "url": url,
        "score": round(prob, 4),
        "phishing_probability": round(prob, 4),
        "verdict": "phishing" if prob >= threshold else "legitimate",
        "reasons": [t for t, _ in hits],
        "engine": engine,
    }


if __name__ == "__main__":
    for u in sys.argv[1:]:
        print(predict_url(u))
