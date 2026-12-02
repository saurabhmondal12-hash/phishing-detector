"""Combine whichever module scores are available into one verdict."""
WEIGHTS = {"url": 0.30, "webpage": 0.30, "email": 0.25, "image": 0.15}


def fuse(modules: dict) -> dict:
    avail = {k: v for k, v in modules.items() if v.get("score") is not None}
    if not avail:
        return {"score": None, "verdict": "unknown", "label": "Nothing to analyze", "reasons": []}
    tw = sum(WEIGHTS[k] for k in avail)
    avg = sum(WEIGHTS[k] * v["score"] for k, v in avail.items()) / tw
    peak = max(v["score"] for v in avail.values())
    # a single strong signal should not be diluted by clean modules
    score = round(0.6 * peak + 0.4 * avg, 4)
    verdict, label = (("safe", "Looks safe") if score < 0.35 else
                      ("suspicious", "Suspicious: be careful") if score < 0.65 else
                      ("phishing", "Likely phishing"))
    top = sorted(avail.items(), key=lambda kv: -kv[1]["score"])
    reasons = [f"[{k}] {r}" for k, v in top for r in v["reasons"][:3]][:6]
    return {"score": score, "verdict": verdict, "label": label, "reasons": reasons}
