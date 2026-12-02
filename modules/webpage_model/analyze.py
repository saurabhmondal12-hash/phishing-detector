"""Webpage module: safe fetching (SSRF-guarded) + DOM-based phishing signals."""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from ..common import squash
from ..url_model.features import BRANDS, registered_domain

MAX_BYTES = 1_000_000
UA = "Mozilla/5.0 (compatible; PhishCheckBot/1.0)"


class UnsafeURL(Exception):
    pass


def _check_public(url: str):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise UnsafeURL("Only http/https URLs can be fetched")
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))
    except socket.gaierror:
        raise UnsafeURL("Domain does not resolve")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            raise UnsafeURL("Refusing to fetch private/internal addresses")


def fetch_page(url: str, max_redirects: int = 3) -> tuple[str, str]:
    """Returns (final_url, html). Validates every redirect hop."""
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    for _ in range(max_redirects + 1):
        _check_public(url)
        r = requests.get(url, headers={"User-Agent": UA}, timeout=8, stream=True, allow_redirects=False)
        if r.is_redirect and r.headers.get("Location"):
            url = urljoin(url, r.headers["Location"])
            continue
        data = r.raw.read(MAX_BYTES, decode_content=True)
        return url, data.decode(r.encoding or "utf-8", errors="replace")
    raise UnsafeURL("Too many redirects")


def analyze_html(html: str, page_url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    page_dom = registered_domain(page_url)
    hits: list[tuple[str, float]] = []

    def external(href: str) -> bool:
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            return False
        full = urljoin(page_url, href)
        return urlparse(full).scheme in ("http", "https") and registered_domain(full) != page_dom

    pw = soup.find("input", {"type": "password"})
    forms = soup.find_all("form")
    if pw:
        hits.append(("Page asks for a password", 1.0))
        if not page_url.startswith("https"):
            hits.append(("Password form served without HTTPS", 1.5))
    if any(external(f.get("action", "")) for f in forms):
        hits.append(("A form submits data to a different domain", 2.5))
    if pw and not any(f.get("action", "").strip() not in ("", "#") for f in forms):
        hits.append(("Login form has no real destination (credentials may be captured by script)", 0.8))

    links = [a.get("href", "") for a in soup.find_all("a")]
    real = [h for h in links if h and not h.startswith(("#", "javascript:"))]
    if real and sum(external(h) for h in real) / len(real) > 0.6 and len(real) > 3:
        hits.append(("Most links point to other websites", 1.0))
    if len(real) <= 2 and pw:
        hits.append(("Login page with almost no other links", 1.0))
    if sum(1 for h in links if h in ("#", "") or h.startswith("javascript:")) >= 4:
        hits.append(("Many dead or empty links", 0.8))

    for fr in soup.find_all("iframe"):
        style = (fr.get("style") or "").replace(" ", "").lower()
        if fr.get("width") in ("0", "1") or fr.get("height") in ("0", "1") or "display:none" in style:
            hits.append(("Hidden iframe", 1.5))
            break

    icon = soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower() if isinstance(r, list) else r and "icon" in r.lower())
    if icon and external(icon.get("href", "")):
        hits.append(("Favicon loaded from another domain", 0.8))

    title = (soup.title.string or "").lower() if soup.title and soup.title.string else ""
    text = soup.get_text(" ", strip=True).lower()[:5000]
    dom_label = page_dom.split(".")[0]
    for b in BRANDS:
        if (b in title or text.count(b) >= 3) and b not in dom_label:
            hits.append((f"Page presents itself as '{b}' but the domain is {page_dom}", 2.5))
            break

    scripts = " ".join(s.get_text() for s in soup.find_all("script"))
    if re.search(r"contextmenu|oncontextmenu", html, re.I):
        hits.append(("Disables right-click (hides page source)", 0.8))
    if re.search(r"eval\(|atob\(|unescape\(|fromCharCode", scripts):
        hits.append(("Obfuscated JavaScript", 1.2))
    if soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)}):
        hits.append(("Automatic redirect via meta refresh", 0.8))
    if re.search(r"(verify|confirm|update).{0,40}(account|identity|card|bank)|(suspend|locked|unusual activity)", text):
        hits.append(("Urgent account-verification language", 1.2))

    return {
        "score": squash(sum(w for _, w in hits)),
        "reasons": [t for t, _ in hits],
        "details": {"forms": len(forms), "has_password_field": bool(pw), "links": len(real)},
    }


def analyze_page_url(url: str) -> dict:
    try:
        final_url, html = fetch_page(url)
    except UnsafeURL as e:
        return {"score": None, "reasons": [], "note": str(e)}
    except Exception as e:
        return {"score": None, "reasons": [], "note": f"Could not fetch page ({type(e).__name__})"}
    out = analyze_html(html, final_url)
    out["final_url"] = final_url
    return out
