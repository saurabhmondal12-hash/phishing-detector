# 🛡️ PhishCheck: one website for URL, email, webpage and image phishing checks

Anyone opens one page, pastes a link / email and/or uploads a screenshot, and gets
one combined verdict plus a per-module breakdown with reasons.

## Run it
```bash
pip install -r requirements.txt
uvicorn api.main:app --reload          # open http://localhost:8000
```
or with Docker (includes Tesseract OCR):
```bash
docker build -t phishcheck . && docker run -p 8000:8000 phishcheck
```

## How it works
| Module | File | What it does |
|--------|------|--------------|
| URL | `modules/url_model/` | 45 lexical features. Uses trained XGBoost if `models/url_model.joblib` exists, otherwise rule-based |
| Webpage | `modules/webpage_model/analyze.py` | Safely fetches the page (SSRF-guarded), checks forms, iframes, brand mismatch, obfuscated JS |
| Email | `modules/email_model/analyze.py` | Header spoofing, urgency language, link text vs. real link, risky attachments, scores every link with the URL module |
| Image | `modules/image_model/analyze.py` | QR decoding (OpenCV) and OCR text (Tesseract), then analyzed like an email/URL |
| Fusion | `fusion/fuse.py` | Weighted average blended with the strongest signal; handles missing modules |

API: `POST /api/analyze` (multipart: `url`, `email_text`, `fetch_page`, `image`).

## Train the real URL model (recommended)
Put PhishTank + Tranco data in `data/raw/urls.csv` (see `data/README.md`), then:
```bash
python -m modules.url_model.train --data data/raw/urls.csv
```
The website picks the model up automatically on restart.

## Security notes for a public deployment
- Page fetching blocks private/loopback/link-local IPs and re-checks every redirect.
  Also run the container with **egress restricted** to the public internet only
  (this closes DNS-rebinding gaps) and never mount secrets into it.
- Built-in rate limit is per-IP and in-memory. Put it behind a reverse proxy
  (Nginx/Cloudflare) for real traffic.
- Uploaded images are analyzed in memory and never stored.

## Roadmap
- [ ] Train the email text model (DistilBERT) and replace the email heuristics
- [ ] Headless-browser screenshots + CLIP brand-similarity (Phishpedia-style)
- [ ] Learn fusion weights by stacking on a labelled multi-modal set
- [ ] Domain-age/WHOIS and Google Safe Browsing lookups
