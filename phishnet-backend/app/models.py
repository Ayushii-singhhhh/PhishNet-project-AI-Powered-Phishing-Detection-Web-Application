"""Phishing model: one gradient-boosting classifier stored as a verified skops file.

The model returns P(phishing) directly. Features that could not be measured are passed as
NaN, which the trees handle natively, so nothing is guessed.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
from skops.io import get_untrusted_types, load

MODEL_DIR = Path(__file__).resolve().parent.parent / "models"
MODEL_FILE = "phishnet-hgb.skops"
CARD_FILE = "model_card.json"

_ALLOWED_TYPES = {"sklearn.ensemble._hist_gradient_boosting.predictor.TreePredictor"}


class ModelIntegrityError(RuntimeError):
    """The model file is not the one described by its card."""


class PhishModel:
    """Loads the model after checking its hash and the object types inside the file."""

    def __init__(self, model_dir: Path = MODEL_DIR) -> None:
        self.card: dict[str, Any] = json.loads((model_dir / CARD_FILE).read_text(encoding="utf-8"))
        path = model_dir / MODEL_FILE
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != self.card["sha256"]:
            raise ModelIntegrityError("model file does not match model_card.json")
        types = get_untrusted_types(file=path)
        unexpected = sorted(set(types) - _ALLOWED_TYPES)
        if unexpected:
            raise ModelIntegrityError(f"unexpected types in model file: {unexpected}")
        self._model = load(path, trusted=types)
        self.features: list[str] = self.card["features"]
        self.version: str = self.card["version"]

    def phishing_probability(self, evidence: dict[str, dict[str, Any]]) -> float:
        """Return P(phishing) from feature evidence; unmeasured features count as missing."""
        row = [
            evidence[name]["value"] if evidence[name]["verified"] else np.nan
            for name in self.features
        ]
        return float(self._model.predict_proba(np.array([row], dtype=np.float64))[0, 1])
