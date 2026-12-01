"""Dependency-light model inference from a JSON spec (no pickle, no ML framework at serving time).

Supported specs (written by research/train_real.py):
  * "gbdt": gradient-boosted regression trees on the log-odds scale (scikit-learn GradientBoostingClassifier)
  * "mlp":  standardised input -> dense layers with ReLU -> sigmoid (also covers logistic regression)
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np

from features import FEATURE_NAMES


class _Base:
    def __init__(self, spec: dict):
        if spec.get("features") != FEATURE_NAMES:
            raise ValueError("model was trained on different features than this server computes; retrain it")
        self.version: str = spec.get("version", "unknown")
        self.algorithm: str = spec.get("algorithm", spec.get("type", "mlp"))
        self.metrics: dict = spec.get("metrics", {})
        # act: ~0.1% false positives on random mainnet traffic; review: ~1% (see research/REPORT.md)
        self.act_threshold = float(spec.get("operating_threshold", 0.8))
        self.review_threshold = float(spec.get("review_threshold", min(0.5, self.act_threshold)))

    def predict_proba(self, x: list[float]) -> float:  # pragma: no cover - abstract
        raise NotImplementedError


class MLPModel(_Base):
    def __init__(self, spec: dict):
        super().__init__(spec)
        self.mean = np.asarray(spec["scaler"]["mean"], dtype=np.float64)
        self.scale = np.asarray(spec["scaler"]["scale"], dtype=np.float64)
        self.scale[self.scale == 0] = 1.0
        self.weights = [np.asarray(w, dtype=np.float64) for w in spec["weights"]]
        self.biases = [np.asarray(b, dtype=np.float64) for b in spec["biases"]]
        if len(self.weights) != len(self.biases) or not self.weights:
            raise ValueError("malformed model: weights/biases mismatch")

    def predict_proba(self, x: list[float]) -> float:
        h = (np.asarray(x, dtype=np.float64) - self.mean) / self.scale
        for i, (w, b) in enumerate(zip(self.weights, self.biases)):
            h = h @ w + b
            if i < len(self.weights) - 1:
                h = np.maximum(h, 0.0)
        z = float(np.clip(h.reshape(-1)[0], -50, 50))
        return 1.0 / (1.0 + math.exp(-z))


class GBDTModel(_Base):
    def __init__(self, spec: dict):
        super().__init__(spec)
        self.init = float(spec["init"])
        self.lr = float(spec["learning_rate"])
        self.trees = [(t["left"], t["right"], t["feature"], t["threshold"], t["value"]) for t in spec["trees"]]

    def predict_proba(self, x: list[float]) -> float:
        # scikit-learn trees compare features as float32; do the same so exported models match exactly
        x = np.asarray(x, dtype=np.float32).astype(np.float64).tolist()
        z = self.init
        for left, right, feat, thr, val in self.trees:
            n = 0
            while left[n] != -1:
                n = left[n] if x[feat[n]] <= thr[n] else right[n]
            z += self.lr * val[n]
        z = max(-50.0, min(50.0, z))
        return 1.0 / (1.0 + math.exp(-z))


def load_spec(spec: dict) -> _Base:
    return GBDTModel(spec) if spec.get("type") == "gbdt" else MLPModel(spec)


def load_model(path: str | Path) -> _Base:
    with open(path, "r", encoding="utf-8") as f:
        return load_spec(json.load(f))
