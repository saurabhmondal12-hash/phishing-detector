"""Train and evaluate the URL phishing classifier.

Usage:
    python -m modules.url_model.train --data data/raw/urls.csv
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, confusion_matrix, f1_score, precision_score,
    recall_score, roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from .features import FEATURE_NAMES, build_feature_frame, registered_domain

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except Exception:  # xgboost missing or broken
    HAS_XGB = False


def make_model(name: str, scale_pos_weight: float = 1.0):
    if name == "xgboost" and HAS_XGB:
        return XGBClassifier(
            n_estimators=300, max_depth=6, learning_rate=0.1,
            subsample=0.8, colsample_bytree=0.8,
            scale_pos_weight=scale_pos_weight, eval_metric="logloss",
            n_jobs=-1, random_state=42,
        )
    return RandomForestClassifier(
        n_estimators=300, class_weight="balanced", n_jobs=-1, random_state=42
    )


def evaluate(y_true, y_prob, threshold=0.5) -> dict:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "threshold": threshold,
        "accuracy": accuracy_score(y_true, y_pred),
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "false_positive_rate": fp / max(fp + tn, 1),
        "roc_auc": roc_auc_score(y_true, y_prob) if len(set(y_true)) > 1 else float("nan"),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/raw/urls.csv")
    ap.add_argument("--model", choices=["xgboost", "random_forest"], default="xgboost")
    ap.add_argument("--out", default="models/url_model.joblib")
    ap.add_argument("--test-size", type=float, default=0.2)
    args = ap.parse_args()

    df = pd.read_csv(args.data).dropna(subset=["url", "label"]).drop_duplicates("url")
    df["label"] = df["label"].astype(int)
    print(f"Loaded {len(df)} URLs | phishing share: {df['label'].mean():.2%}")

    print("Extracting features...")
    X = build_feature_frame(df["url"])[FEATURE_NAMES]
    y = df["label"].to_numpy()

    # Group split by registered domain: the same domain never lands in both train
    # and test, which prevents leakage and gives an honest score.
    groups = df["url"].map(registered_domain).to_numpy()
    gss = GroupShuffleSplit(n_splits=1, test_size=args.test_size, random_state=42)
    tr, te = next(gss.split(X, y, groups))

    pos, neg = (y[tr] == 1).sum(), (y[tr] == 0).sum()
    model = make_model(args.model, scale_pos_weight=neg / max(pos, 1))
    print(f"Training {type(model).__name__} on {len(tr)} samples...")
    model.fit(X.iloc[tr], y[tr])

    prob = model.predict_proba(X.iloc[te])[:, 1]
    metrics = evaluate(y[te], prob)
    print(json.dumps(metrics, indent=2))

    if hasattr(model, "feature_importances_"):
        imp = pd.Series(model.feature_importances_, index=FEATURE_NAMES).sort_values(ascending=False)
        print("\nTop 10 features:\n", imp.head(10).round(4).to_string())

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURE_NAMES}, args.out)
    Path(args.out).with_suffix(".metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"\nSaved model to {args.out}")


if __name__ == "__main__":
    main()
