"""Ensemble inference for PhishNet without TensorFlow or h5py.

Label convention:
    In the UCI Phishing Websites dataset (phishing.csv), ``class == 1`` means
    LEGITIMATE and ``class == 0`` means PHISHING. Every model's positive-class
    output ``P(class 1)`` is therefore the probability that a site is
    legitimate, so ``P(phishing) = 1.0 - P(class 1)``.
"""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np


class Ensemble:
    """Loads scaler, PCA, Random Forest, SVM, and plain-NumPy MLP weights."""

    def __init__(self, models_dir: Path | None = None) -> None:
        base = models_dir or (Path(__file__).resolve().parent.parent / "models")
        self.scaler = joblib.load(base / "scaler.pkl")
        self.pca = joblib.load(base / "pca.pkl")
        self.rf_model = joblib.load(base / "rf_model.pkl")
        self.rf_model.n_jobs = 1  # starting threads costs more than scoring one row
        self.svm_model = joblib.load(base / "svm_model.pkl")

        with np.load(base / "ann_weights.npz") as weights:
            self.k3 = np.array(weights["k3"], dtype=np.float64)
            self.b3 = np.array(weights["b3"], dtype=np.float64)
            self.k4 = np.array(weights["k4"], dtype=np.float64)
            self.b4 = np.array(weights["b4"], dtype=np.float64)
            self.k5 = np.array(weights["k5"], dtype=np.float64)
            self.b5 = np.array(weights["b5"], dtype=np.float64)

    def _ann_prob_legit(self, z: np.ndarray) -> float:
        """Forward pass of the 3-layer MLP returning P(class 1 = legitimate)."""
        h1 = np.maximum(0.0, z @ self.k3 + self.b3)
        h2 = np.maximum(0.0, h1 @ self.k4 + self.b4)
        logit = float(np.asarray(h2 @ self.k5 + self.b5).ravel()[0])
        return float(1.0 / (1.0 + np.exp(-np.clip(logit, -500.0, 500.0))))

    def predict(self, vector: list[int]) -> dict[str, float]:
        """Return per-model and mean phishing probabilities P(phishing) = 1 - P(class 1)."""
        arr = np.asarray(vector, dtype=np.float64).reshape(1, -1)
        z = self.pca.transform(self.scaler.transform(arr))

        rf_phish = 1.0 - float(self.rf_model.predict_proba(z)[0, 1])
        svm_phish = 1.0 - float(self.svm_model.predict_proba(z)[0, 1])
        ann_phish = 1.0 - self._ann_prob_legit(z)
        mean_phish = (rf_phish + svm_phish + ann_phish) / 3.0

        return {
            "random_forest": rf_phish,
            "svm": svm_phish,
            "ann": ann_phish,
            "mean": mean_phish,
        }
