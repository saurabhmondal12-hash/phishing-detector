"""Email module: headers + body heuristics, and runs the URL module on every link."""
from __future__ import annotations

import re
from email import message_from_string
from email.utils import parseaddr
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from ..common import squash
from ..url_model.features import BRANDS, registered_domain
from ..url_model.predict import predict_url

URGENCY = ["urgent", "immediately", "within 24 hours", "act now", "final notice", "suspended",
           "will be closed", "limited time", "expires", "unusual activity", "verify your",
           "confirm your", "locked", "security alert", "failure to"]
CREDS = ["password", "login", "sign in", "social security", "ssn", "credit card", "card number",
         "otp", "pin", "bank account", "cvv", "update your payment"]
MONEY = ["gift card", "wire transfer", "bitcoin", "lottery", "winner", "inheritance", "refund"]
BAD_ATTACH = (".html", ".htm", ".zip", ".exe", ".scr", ".iso", ".js", ".docm", ".xlsm")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def _body(msg) -> tuple[str, str]:
    text, html = "", ""
    for part in (msg.walk() if msg.is_multipart() else [msg]):
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            payload = part.get_payload(decode=True)
            s = payload.decode(part.get_content_charset() or "utf-8", errors="replace") if payload else str(part.get_payload())
            if ctype == "text/html":
                html += s
            else:
                text += s
    return text, html


def analyze_email(raw: str) -> dict:
    has_headers = bool(re.match(r"^\s*(From|Subject|Received|Return-Path|Reply-To|Date|To):", raw, re.I | re.M))
    msg = message_from_string(raw) if has_headers else message_from_string("\n" + raw)
    text, html = _body(msg)
    if not (text or html):
        text = raw
    visible = text + " " + (BeautifulSoup(html, "html.parser").get_text(" ") if html else "")
    low = (str(msg.get("Subject", "")) + " " + visible).lower()
    hits: list[tuple[str, float]] = []

    # --- headers
    name, addr = parseaddr(str(msg.get("From", "")))
    _, reply = parseaddr(str(msg.get("Reply-To", "")))
    from_dom = addr.split("@")[-1].lower() if "@" in addr else ""
    if reply and from_dom and registered_domain(reply.split("@")[-1]) != registered_domain(from_dom):
        hits.append(("Reply-To address differs from the sender's domain", 2.0))
    for b in BRANDS:
        if b in name.lower() and from_dom and b not in from_dom:
            hits.append((f"Display name claims '{b}' but the email comes from {from_dom}", 2.5))
            break
    auth = str(msg.get("Authentication-Results", "")).lower() + str(msg.get("Received-SPF", "")).lower()
    if re.search(r"(spf|dkim|dmarc)=(fail|softfail|none)|^fail|softfail", auth):
        hits.append(("Sender authentication (SPF/DKIM/DMARC) failed", 2.0))

    # --- language
    u = sum(k in low for k in URGENCY)
    if u:
        hits.append((f"Pressure/urgency language ({u} cue{'s' if u > 1 else ''})", min(0.8 * u, 2.4)))
    c = sum(k in low for k in CREDS)
    if c:
        hits.append(("Asks for credentials or sensitive data", min(0.8 * c, 2.0)))
    if any(k in low for k in MONEY):
        hits.append(("Money/prize/payment lure", 1.2))
    if re.search(r"dear (customer|user|client|member|account holder)", low):
        hits.append(("Generic greeting instead of your name", 0.8))

    # --- attachments
    for part in msg.walk():
        fn = part.get_filename()
        if fn and fn.lower().endswith(BAD_ATTACH):
            hits.append((f"Risky attachment type: {fn}", 2.0))
            break

    # --- links
    links = set(URL_RE.findall(visible))
    mismatch = False
    if html:
        for a in BeautifulSoup(html, "html.parser").find_all("a", href=True):
            href = a["href"]
            if href.startswith("http"):
                links.add(href)
                shown = a.get_text(" ", strip=True)
                m = URL_RE.search(shown) or re.search(r"\b[\w-]+(\.[\w-]+)+\b", shown)
                if m and "." in m.group(0):
                    shown_url = m.group(0) if m.group(0).startswith("http") else "http://" + m.group(0)
                    if registered_domain(shown_url) != registered_domain(href):
                        mismatch = True
    if mismatch:
        hits.append(("A link's visible text shows a different site than where it goes", 3.0))

    link_results = [predict_url(l) for l in list(links)[:10]]
    if link_results:
        worst = max(link_results, key=lambda r: r["score"])
        if worst["score"] >= 0.5:
            hits.append((f"Suspicious link found: {worst['url'][:80]}", 3.0 * worst["score"]))

    return {
        "score": squash(sum(w for _, w in hits)),
        "reasons": [t for t, _ in hits],
        "links": [{"url": r["url"], "score": r["score"]} for r in link_results],
    }
