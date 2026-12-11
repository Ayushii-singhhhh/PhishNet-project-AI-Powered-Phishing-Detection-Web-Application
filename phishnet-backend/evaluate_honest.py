"""Honest evaluation of Random Forest and SVM on a de-duplicated PhishNet split.

Why this exists:
    The raw UCI Phishing Websites dataset contains thousands of duplicate
    feature vectors. Performing a random train/test split before removing
    duplicates leaks identical rows from the training set into the test set,
    causing models (especially Random Forest) to memorize repeated samples and
    artificially inflating accuracy (such as the earlier 95.88% figure).

    This script removes exact and contradictory duplicates first, then fits
    the StandardScaler -> PCA(16) -> RF/SVM pipeline on the training split and
    reports accuracy, precision, recall, and F1 on the held-out unique-row
    test set.
"""

from __future__ import annotations

import json
from pathlib import Path

from sklearn.decomposition import PCA
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

from train_models import compute_metrics, load_deduplicated_dataset


def main() -> None:
    csv_path = Path(__file__).resolve().parent / "phishing.csv"
    X, y = load_deduplicated_dataset(csv_path)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    pca = PCA(n_components=16, random_state=42)
    X_train_pca = pca.fit_transform(X_train_scaled)
    X_test_pca = pca.transform(X_test_scaled)

    rf_model = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1)
    rf_model.fit(X_train_pca, y_train)
    rf_probs = rf_model.predict_proba(X_test_pca)[:, 1]

    svm_model = SVC(kernel="rbf", probability=True, random_state=42)
    svm_model.fit(X_train_pca, y_train)
    svm_probs = svm_model.predict_proba(X_test_pca)[:, 1]

    results = {
        "unique_samples": int(len(X)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "Random Forest": {
            k: v
            for k, v in compute_metrics(y_test, rf_probs).items()
            if k in ("accuracy", "precision", "recall", "f1")
        },
        "SVM": {
            k: v
            for k, v in compute_metrics(y_test, svm_probs).items()
            if k in ("accuracy", "precision", "recall", "f1")
        },
    }
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
