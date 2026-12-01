"""Train the transaction-risk MLP and export it as JSON (model.json).

IMPORTANT: the training data here is SYNTHETIC. It encodes rough priors (large transfers, heavy
calldata, gas-price races are riskier) and exists so the pipeline is runnable end to end. Before
relying on the score, replace `synthetic_dataset()` with labelled historical transactions
(e.g. known exploit/drainer txs vs. a random sample of normal traffic).

Usage:  python train.py [--out model.json] [--seed 42] [--samples 20000]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent))
from features import FEATURE_NAMES, WEI_PER_ETH, WEI_PER_GWEI, TxInput, extract  # noqa: E402


def _tx(value_eth, calldata_bytes, gas, gas_price_gwei, creation=False) -> TxInput:
    return TxInput(
        value_wei=int(value_eth * WEI_PER_ETH),
        input_hex="0x" + "00" * int(calldata_bytes),
        gas=int(gas),
        gas_price_wei=int(gas_price_gwei * WEI_PER_GWEI),
        to=None if creation else "0x" + "11" * 20,
    )


def synthetic_dataset(n: int, seed: int):
    rng = np.random.default_rng(seed)
    X, y = [], []
    n_benign = int(n * 0.8)  # imbalanced, like real traffic
    for _ in range(n_benign):
        kind = rng.random()
        if kind < 0.5:  # plain ETH transfer
            tx = _tx(rng.lognormal(-2.5, 1.5), 0, 21000, rng.lognormal(3.0, 0.5))
        elif kind < 0.95:  # normal contract call
            tx = _tx(rng.lognormal(-4, 2) * (rng.random() < 0.3), rng.integers(4, 600),
                     rng.integers(40_000, 350_000), rng.lognormal(3.0, 0.5))
        else:  # deployment
            tx = _tx(0, rng.integers(500, 20_000), rng.integers(300_000, 5_000_000),
                     rng.lognormal(3.0, 0.5), creation=True)
        X.append(extract(tx)); y.append(0)
    for _ in range(n - n_benign):
        kind = rng.random()
        if kind < 0.4:  # large drain / high-value movement
            tx = _tx(rng.lognormal(2.5, 1.2), rng.integers(0, 100), rng.integers(21_000, 200_000),
                     rng.lognormal(3.5, 0.8))
        elif kind < 0.75:  # exploit call: heavy calldata, high gas, priority bidding
            tx = _tx(rng.lognormal(-1, 2) * (rng.random() < 0.5), rng.integers(300, 4_000),
                     rng.integers(400_000, 8_000_000), rng.lognormal(5.0, 1.0))
        else:  # exploit contract deployment
            tx = _tx(rng.lognormal(-1, 1.5), rng.integers(2_000, 24_000), rng.integers(1_000_000, 10_000_000),
                     rng.lognormal(4.5, 1.0), creation=True)
        X.append(extract(tx)); y.append(1)
    return np.asarray(X), np.asarray(y)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "model.json"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--samples", type=int, default=20_000)
    args = ap.parse_args()

    X, y = synthetic_dataset(args.samples, args.seed)
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2, stratify=y, random_state=args.seed)

    scaler = StandardScaler().fit(X_tr)
    clf = MLPClassifier(hidden_layer_sizes=(32, 16), activation="relu", alpha=1e-3,
                        max_iter=400, early_stopping=True, random_state=args.seed)
    clf.fit(scaler.transform(X_tr), y_tr)

    proba = clf.predict_proba(scaler.transform(X_te))[:, 1]
    metrics = {
        "roc_auc": round(float(roc_auc_score(y_te, proba)), 4),
        "pr_auc": round(float(average_precision_score(y_te, proba)), 4),
        "test_size": int(len(y_te)),
        "data": "synthetic",
    }
    print(classification_report(y_te, (proba >= 0.5).astype(int), target_names=["benign", "malicious"]))
    print("metrics:", metrics)

    spec = {
        "version": datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"),
        "features": FEATURE_NAMES,
        "scaler": {"mean": scaler.mean_.tolist(), "scale": scaler.scale_.tolist()},
        "weights": [w.tolist() for w in clf.coefs_],
        "biases": [b.tolist() for b in clf.intercepts_],
        "metrics": metrics,
        "seed": args.seed,
    }
    Path(args.out).write_text(json.dumps(spec), encoding="utf-8")
    print(f"saved {args.out}")


if __name__ == "__main__":
    main()
