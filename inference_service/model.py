"""Dependency-light MLP inference: a JSON file of weights and a numpy forward pass.

The model is trained with scikit-learn (see train.py) and exported as plain JSON, so the
serving container never unpickles anything and does not need torch/sklearn installed.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from features import FEATURE_NAMES


class MLPModel:
    def __init__(self, spec: dict):
        if spec.get("features") != FEATURE_NAMES:
            raise ValueError(f"model features {spec.get('features')} != expected {FEATURE_NAMES}")
        self.version: str = spec.get("version", "unknown")
        self.metrics: dict = spec.get("metrics", {})
        self.mean = np.asarray(spec["scaler"]["mean"], dtype=np.float64)
        self.scale = np.asarray(spec["scaler"]["scale"], dtype=np.float64)
        self.weights = [np.asarray(w, dtype=np.float64) for w in spec["weights"]]
        self.biases = [np.asarray(b, dtype=np.float64) for b in spec["biases"]]
        if len(self.weights) != len(self.biases) or not self.weights:
            raise ValueError("malformed model: weights/biases mismatch")

    @classmethod
    def load(cls, path: str | Path) -> "MLPModel":
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))

    def predict_proba(self, x: list[float]) -> float:
        h = (np.asarray(x, dtype=np.float64) - self.mean) / self.scale
        for i, (w, b) in enumerate(zip(self.weights, self.biases)):
            h = h @ w + b
            if i < len(self.weights) - 1:
                h = np.maximum(h, 0.0)  # ReLU
        z = float(np.clip(h.reshape(-1)[0], -50, 50))
        return 1.0 / (1.0 + np.exp(-z))
