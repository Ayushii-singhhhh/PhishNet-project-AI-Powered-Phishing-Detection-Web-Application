"""Train the phishing model on de-duplicated UCI data and write it with its model card.

Run from phishnet-backend:  python train_models.py
"""

from __future__ import annotations

import csv
import hashlib
import json
from collections import Counter
from datetime import date
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from skops.io import dump

from app.features import PAGE_CONTENT_FEATURES
from app.models import CARD_FILE, MODEL_DIR, MODEL_FILE

DATASET = Path(__file__).resolve().parent / "phishing.csv"

# Features PhishNet can measure whose 2015 values point the right way. Left out:
#  - WebsiteTraffic, PageRank, GoogleIndex, LinksPointingToPage, StatsReport: the services
#    behind them are retired, so they could only be guessed.
#  - ShortURL, Redirecting//, DomainRegLen, Favicon, HTTPSDomainURL, InfoEmail, AbnormalURL,
#    WebsiteForwarding, UsingPopupWindow, IframeRedirection: in the 2015 data the warning value
#    is more common on legitimate sites, so a model would learn the opposite of the truth.
MODEL_FEATURES = [
    "UsingIP",
    "LongURL",
    "Symbol@",
    "PrefixSuffix-",
    "SubDomains",
    "HTTPS",
    "NonStdPort",
    "RequestURL",
    "AnchorURL",
    "LinksInScriptTags",
    "ServerFormHandler",
    "StatusBarCust",
    "DisableRightClick",
    "AgeofDomain",
    "DNSRecording",
]
MISSING_PAGE_SHARE = 0.3
SEED = 42


def load_dataset(path: Path = DATASET) -> tuple[np.ndarray, np.ndarray]:
    """Return (X, y) with y = 1 for phishing.

    Exact duplicates and rows with contradictory labels are dropped first, so no row can
    appear in both the training and the test split. In the CSV, class 1 means legitimate.
    """
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        columns = [c for c in reader.fieldnames or [] if c not in ("Index", "class")]
        rows = {(tuple(int(r[c]) for c in columns), int(r["class"])) for r in reader}
    seen = Counter(values for values, _ in rows)
    clean = sorted(row for row in rows if seen[row[0]] == 1)
    X = np.array([values for values, _ in clean], dtype=np.float64)
    y = np.array([1 - label for _, label in clean])
    return X[:, [columns.index(name) for name in MODEL_FEATURES]], y


def without_page(X: np.ndarray, rows: np.ndarray | slice = slice(None)) -> np.ndarray:
    """Blank the page-content features, as when a site does not load."""
    X = X.copy()
    for i, name in enumerate(MODEL_FEATURES):
        if name in PAGE_CONTENT_FEATURES:
            X[rows, i] = np.nan
    return X


def train(X: np.ndarray, y: np.ndarray) -> HistGradientBoostingClassifier:
    """Fit on data where some pages are missing. Safer values may only lower the risk."""
    missing = np.random.default_rng(SEED).random(len(X)) < MISSING_PAGE_SHARE
    model = HistGradientBoostingClassifier(
        monotonic_cst=[-1] * len(MODEL_FEATURES), random_state=SEED
    )
    return model.fit(without_page(X, missing), y)


def compute_metrics(y: np.ndarray, probability: np.ndarray) -> dict[str, float]:
    """Metrics with phishing as the positive class."""
    called = probability >= 0.5
    return {
        "accuracy": round(float(accuracy_score(y, called)), 4),
        "precision": round(float(precision_score(y, called)), 4),
        "recall": round(float(recall_score(y, called)), 4),
        "f1": round(float(f1_score(y, called)), 4),
        "auc": round(float(roc_auc_score(y, probability)), 4),
    }


def main() -> None:
    X, y = load_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=SEED, stratify=y
    )
    model = train(X_train, y_train)

    path = MODEL_DIR / MODEL_FILE
    dump(model, path)
    card = {
        "version": f"hgb-{date.today():%Y.%m.%d}",
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "sklearn": sklearn.__version__,
        "dataset": "UCI Phishing Websites (2015), de-duplicated",
        "positive_class": "phishing",
        "features": MODEL_FEATURES,
        "samples_total": len(X),
        "samples_train": len(X_train),
        "samples_test": len(X_test),
        "models": {
            "PhishNet model": compute_metrics(y_test, model.predict_proba(X_test)[:, 1]),
            "When the page does not load": compute_metrics(
                y_test, model.predict_proba(without_page(X_test))[:, 1]
            ),
        },
    }
    text = json.dumps(card, indent=2) + "\n"
    (MODEL_DIR / CARD_FILE).write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    main()
