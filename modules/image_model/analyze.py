"""Image module: QR-code decoding + OCR text analysis. Works with whatever is installed."""
from __future__ import annotations

import io

import numpy as np
from PIL import Image

from ..common import squash
from ..url_model.predict import predict_url


def _qr(img: Image.Image) -> list[str]:
    try:
        import cv2
        arr = cv2.cvtColor(np.array(img.convert("RGB")), cv2.COLOR_RGB2BGR)
        val, _, _ = cv2.QRCodeDetector().detectAndDecode(arr)
        return [val] if val else []
    except Exception:
        return []


def _ocr(img: Image.Image) -> str | None:
    try:
        import pytesseract
        return pytesseract.image_to_string(img)
    except Exception:
        return None


def analyze_image(data: bytes) -> dict:
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        return {"score": None, "reasons": [], "note": "Could not read the image file"}
    img.thumbnail((2000, 2000))

    hits: list[tuple[str, float]] = []
    notes = []
    qr_links = _qr(img)
    for q in qr_links:
        if q.startswith("http"):
            r = predict_url(q)
            hits.append((f"QR code leads to {q[:70]} (risk {int(r['score']*100)}%)", 3.0 * r["score"]))
            hits += [(x, 0.0) for x in r["reasons"][:3]]
        else:
            notes.append("QR code contains non-URL data")

    text = _ocr(img)
    ocr_available = text is not None
    if ocr_available and text.strip():
        from ..email_model.analyze import analyze_email
        r = analyze_email(text)
        hits += [(f"Text in image: {x}", 0.0) for x in r["reasons"]]
        hits.append(("Text in image reads like a phishing message", 3.0 * r["score"]))
    elif not ocr_available:
        notes.append("OCR not installed on the server (install Tesseract to read text in images)")

    if not qr_links and not ocr_available:
        return {"score": None, "reasons": [], "note": "; ".join(notes) or "Nothing to analyze"}
    return {
        "score": squash(sum(w for _, w in hits)),
        "reasons": [t for t, _ in hits],
        "extracted_text": (text or "").strip()[:500],
        "qr_codes": qr_links,
        "note": "; ".join(notes),
    }
