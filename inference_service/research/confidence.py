"""95% confidence intervals for the shipped model's headline metrics (cluster bootstrap by counterparty).

Uses the out-of-fold predictions saved by experiments.py (the "gbdt" variant there has exactly the
shipped gbdt_d4 configuration, folds and seed). Resamples whole counterparty groups, not rows, because
transactions of one scam campaign are correlated. Writes research/CONFIDENCE.md.
"""
from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score

ROOT = Path(__file__).resolve().parents[1]
B = 300


def recall_at_fpr(y, p, ctrl, fpr):
    neg = np.sort(p[ctrl & (y == 0)])
    thr = neg[min(len(neg) - 1, int(len(neg) * (1 - fpr)))]
    return float((p[y == 1] > thr).mean())


def main() -> None:
    z = np.load(ROOT / "research/data/oof_experiments.npz")
    y, ctrl, p = z["y"], z["ctrl"], z["gbdt"]
    df = pd.read_csv(ROOT / "research/data/dataset.csv.gz", dtype=str, keep_default_na=False, usecols=["label", "target", "to", "from"])
    groups = np.where(y == 1, df.target.where(df.target != "", df.to), df["from"])
    codes, inv = np.unique(groups, return_inverse=True)
    members = [np.flatnonzero(inv == g) for g in range(len(codes))]
    rng = np.random.default_rng(0)
    point = {"recall@0.1% FPR": recall_at_fpr(y, p, ctrl, 0.001), "recall@1% FPR": recall_at_fpr(y, p, ctrl, 0.01),
             "PR-AUC": average_precision_score(y, p), "ROC-AUC": roc_auc_score(y, p)}
    samples = {k: [] for k in point}
    for _ in range(B):
        idx = np.concatenate([members[g] for g in rng.integers(0, len(members), len(members))])
        yb, pb, cb = y[idx], p[idx], ctrl[idx]
        samples["recall@0.1% FPR"].append(recall_at_fpr(yb, pb, cb, 0.001))
        samples["recall@1% FPR"].append(recall_at_fpr(yb, pb, cb, 0.01))
        samples["PR-AUC"].append(average_precision_score(yb, pb))
        samples["ROC-AUC"].append(roc_auc_score(yb, pb))
    lines = ["# Confidence intervals (shipped model, grouped 5-fold CV)", "",
             f"95% intervals from a {B}-resample cluster bootstrap over {len(codes):,} counterparty groups.", "",
             "| metric | estimate | 95% CI |", "|---|---|---|"]
    for k, v in point.items():
        lo, hi = np.percentile(samples[k], [2.5, 97.5])
        lines.append(f"| {k} | {v:.3f} | {lo:.3f} – {hi:.3f} |")
        print(f"{k:<18} {v:.3f}  [{lo:.3f}, {hi:.3f}]")
    lines += ["", "The 0.1% operating point is set by roughly 24 of the ~23,760 random-traffic transactions, so it is the",
              "noisiest number in the report; treat differences smaller than its interval as noise."]
    (ROOT / "research/CONFIDENCE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
