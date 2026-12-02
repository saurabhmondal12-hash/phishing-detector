"""PhishCheck: one website, one API. Run: uvicorn api.main:app --reload"""
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse

from fusion.fuse import fuse
from modules.email_model.analyze import analyze_email
from modules.image_model.analyze import analyze_image
from modules.url_model.predict import predict_url
from modules.webpage_model.analyze import analyze_page_url

app = FastAPI(title="PhishCheck")
UI = Path(__file__).resolve().parent.parent / "ui" / "index.html"
MAX_IMAGE = 5 * 1024 * 1024
_hits: dict[str, deque] = defaultdict(deque)


def _rate_limit(ip: str, limit: int = 20, window: int = 60):
    q, now = _hits[ip], time.time()
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "Too many requests, please wait a minute.")
    q.append(now)


@app.get("/")
def home():
    return FileResponse(UI)


@app.get("/api/health")
def health():
    return {"ok": True}


@app.post("/api/analyze")
async def analyze(
    request: Request,
    url: str = Form(""),
    email_text: str = Form(""),
    fetch_page: bool = Form(True),
    image: UploadFile | None = File(None),
):
    _rate_limit(request.client.host if request.client else "unknown")
    url, email_text = url.strip()[:2000], email_text[:100_000]
    img_bytes = await image.read(MAX_IMAGE + 1) if image and image.filename else b""
    if len(img_bytes) > MAX_IMAGE:
        raise HTTPException(413, "Image too large (max 5 MB)")
    if not (url or email_text.strip() or img_bytes):
        raise HTTPException(400, "Provide a URL, email text, or an image.")

    modules = {}
    if url:
        modules["url"] = predict_url(url)
        if fetch_page:
            modules["webpage"] = analyze_page_url(url)
    if email_text.strip():
        modules["email"] = analyze_email(email_text)
    if img_bytes:
        modules["image"] = analyze_image(img_bytes)
    return {"overall": fuse(modules), "modules": modules}
