"""Train and evaluate Random Forest, SVM, and MLP (ANN) models on de-duplicated PhishNet data."""

import csv
import json
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.decomposition import PCA
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC


def load_deduplicated_dataset(csv_path: Path) -> tuple[np.ndarray, np.ndarray]:
    """Load CSV, drop Index, remove exact duplicates, and drop contradictory duplicates."""
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        feature_cols = [c for c in (reader.fieldnames or []) if c not in ("Index", "class")]

        seen_exact: set[tuple[tuple[int, ...], int]] = set()
        exact_dedup_rows: list[tuple[tuple[int, ...], int]] = []

        for row in reader:
            features = tuple(int(row[c]) for c in feature_cols)
            label = int(row["class"])
            key = (features, label)
            if key not in seen_exact:
                seen_exact.add(key)
                exact_dedup_rows.append(key)

    # Any feature tuple appearing more than once after exact dedup has conflicting labels
    feature_counts = Counter(features for features, _ in exact_dedup_rows)
    clean_rows = [
        (features, label)
        for features, label in exact_dedup_rows
        if feature_counts[features] == 1
    ]

    X = np.array([features for features, _ in clean_rows], dtype=np.float64)
    y = np.array([label for _, label in clean_rows], dtype=np.int64)
    return X, y


def compute_metrics(y_true: np.ndarray, probs: np.ndarray) -> dict[str, float]:
    """Compute rounded metrics with phishing (class 0) as the positive class.

    probs holds P(class 1 = legitimate), so precision answers "of the links called phishing,
    how many were?" and recall answers "of the phishing links, how many were caught?".
    """
    preds = (probs >= 0.5).astype(int)
    return {
        "accuracy": round(float(accuracy_score(y_true, preds)), 4),
        "precision": round(float(precision_score(y_true, preds, pos_label=0)), 4),
        "recall": round(float(recall_score(y_true, preds, pos_label=0)), 4),
        "f1": round(float(f1_score(y_true, preds, pos_label=0)), 4),
        "auc": round(float(roc_auc_score(y_true, probs)), 4),
    }


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    csv_path = base_dir / "phishing.csv"
    models_dir = base_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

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

    svm_model = SVC(kernel="rbf", probability=True, random_state=42)
    svm_model.fit(X_train_pca, y_train)

    ann_model = MLPClassifier(
        hidden_layer_sizes=(6, 6),
        activation="relu",
        max_iter=1500,
        random_state=42,
    )
    ann_model.fit(X_train_pca, y_train)

    rf_probs = rf_model.predict_proba(X_test_pca)[:, 1]
    svm_probs = svm_model.predict_proba(X_test_pca)[:, 1]
    ann_probs = ann_model.predict_proba(X_test_pca)[:, 1]
    ensemble_probs = (rf_probs + svm_probs + ann_probs) / 3.0

    metrics_payload = {
        "positive_class": "phishing",
        "samples_total": int(len(X)),
        "samples_train": int(len(X_train)),
        "samples_test": int(len(X_test)),
        "models": {
            "Random Forest": compute_metrics(y_test, rf_probs),
            "SVM": compute_metrics(y_test, svm_probs),
            "ANN": compute_metrics(y_test, ann_probs),
            "Ensemble (average)": compute_metrics(y_test, ensemble_probs),
        },
    }

    joblib.dump(scaler, models_dir / "scaler.pkl", compress=3)
    joblib.dump(pca, models_dir / "pca.pkl", compress=3)
    joblib.dump(rf_model, models_dir / "rf_model.pkl", compress=3)
    joblib.dump(svm_model, models_dir / "svm_model.pkl", compress=3)

    np.savez(
        models_dir / "ann_weights.npz",
        k3=ann_model.coefs_[0],
        b3=ann_model.intercepts_[0],
        k4=ann_model.coefs_[1],
        b4=ann_model.intercepts_[1],
        k5=ann_model.coefs_[2],
        b5=ann_model.intercepts_[2],
    )

    (models_dir / "metrics.json").write_text(
        json.dumps(metrics_payload, indent=2) + "\n", encoding="utf-8"
    )

    print(json.dumps(metrics_payload, indent=2))


if __name__ == "__main__":
    main()
