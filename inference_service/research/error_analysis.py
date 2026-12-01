"""Out-of-fold error analysis: which random-traffic txs get flagged, which phishing txs are missed."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "research"))
from features import FEATURE_NAMES, extract  # noqa: E402
from train_real import to_input  # noqa: E402

df = pd.read_csv(ROOT / "research/data/dataset.csv.gz", dtype=str, keep_default_na=False)
y = df.label.astype(int).to_numpy()
txs = [to_input(r) for _, r in df.iterrows()]
X = np.array([extract(t) for t in txs])
groups = np.where(y == 1, df.target.where(df.target != "", df.to), df["from"])
oof = np.zeros(len(y))
for tr, te in GroupKFold(5).split(X, y, groups):
    m = GradientBoostingClassifier(n_estimators=300, max_depth=3, learning_rate=0.08, subsample=0.8, random_state=0).fit(X[tr], y[tr])
    oof[te] = m.predict_proba(X[te])[:, 1]
df["p"] = oof
df["cat"] = [t.category for t in txs]
df["sel"] = df.input.str.slice(0, 10)
df["to_contract"] = df.to_is_contract
ctrl = df[(df.source == "control")]
fp = ctrl[ctrl.p >= 0.8]
print(f"random-traffic false positives: {len(fp)} / {len(ctrl)}")
print(fp.groupby(["cat", "sel"]).size().sort_values(ascending=False).head(12).to_string())
print("\nFP `to` addresses (repeat offenders):"); print(fp.to.value_counts().head(8).to_string())
print("\nFP value>0 share", round((fp.value != "0").mean(), 2), "| FP sender nonce median", fp.nonce.astype(int).median(),
      "| ctrl nonce median", ctrl.nonce.astype(int).median())
fn = df[(df.label == 1) & (df.p < 0.8)]
print(f"\nmissed phishing: {len(fn)}"); print(fn.groupby(["category", "cat"]).size().sort_values(ascending=False).head(10).to_string())
df[["tx_hash", "label", "source", "category", "cat", "sel", "to", "value", "p"]].to_csv(ROOT / "research/data/oof.csv", index=False)
