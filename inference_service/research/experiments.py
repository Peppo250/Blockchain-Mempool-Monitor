"""Low-false-positive experiments: random-traffic weighting and GBDT+MLP averaging (grouped 5-fold CV).

Saves out-of-fold predictions to research/data/oof_experiments.npz and prints recall at 0.1% / 1%
false-positive rate on random same-block traffic for each variant and for averaged ensembles.
"""
from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import GroupKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "research"))
from features import extract  # noqa: E402
from train_real import recall_at_fpr, to_input  # noqa: E402


def gbdt():
    return GradientBoostingClassifier(n_estimators=600, max_depth=4, learning_rate=0.05, subsample=0.8,
                                      min_samples_leaf=20, random_state=0)


def mlp(seed=0):
    return make_pipeline(StandardScaler(), MLPClassifier(hidden_layer_sizes=(64, 32), alpha=1e-3, max_iter=800,
                                                         early_stopping=True, random_state=seed))


def main() -> None:
    df = pd.read_csv(ROOT / "research/data/dataset.csv.gz", dtype=str, keep_default_na=False)
    y = df.label.astype(int).to_numpy()
    X = np.array([extract(to_input(r)) for _, r in df.iterrows()])
    ctrl = (df.source == "control").to_numpy()
    groups = np.where(y == 1, df.target.where(df.target != "", df.to), df["from"])
    variants = {"gbdt": np.zeros(len(y)), "gbdt_w3": np.zeros(len(y)), "mlp64": np.zeros(len(y)), "mlp64_s1": np.zeros(len(y))}
    for k, (tr, te) in enumerate(GroupKFold(5).split(X, y, groups)):
        w = np.where(ctrl[tr] & (y[tr] == 0), 3.0, 1.0)
        variants["gbdt"][te] = gbdt().fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
        variants["gbdt_w3"][te] = gbdt().fit(X[tr], y[tr], sample_weight=w).predict_proba(X[te])[:, 1]
        variants["mlp64"][te] = mlp(0).fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
        variants["mlp64_s1"][te] = mlp(1).fit(X[tr], y[tr]).predict_proba(X[te])[:, 1]
        print(f"fold {k + 1}/5 done", flush=True)
    np.savez(ROOT / "research/data/oof_experiments.npz", y=y, ctrl=ctrl, **variants)
    combos = {**variants,
              "avg(gbdt, mlp64)": (variants["gbdt"] + variants["mlp64"]) / 2,
              "avg(gbdt_w3, mlp64)": (variants["gbdt_w3"] + variants["mlp64"]) / 2,
              "avg(gbdt_w3, mlp64, mlp64_s1)": (variants["gbdt_w3"] + variants["mlp64"] + variants["mlp64_s1"]) / 3}
    print(f"{'variant':<32}{'recall@0.1%':>12}{'recall@1%':>11}")
    for name, p in combos.items():
        r01, _ = recall_at_fpr(y, p, ctrl, 0.001)
        r1, _ = recall_at_fpr(y, p, ctrl, 0.01)
        print(f"{name:<32}{r01:>12.4f}{r1:>11.4f}")


if __name__ == "__main__":
    main()
