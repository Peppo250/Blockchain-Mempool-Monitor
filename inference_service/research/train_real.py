"""Train and evaluate transaction-risk models on the real dataset built by build_dataset.py.

Evaluation is leakage-aware:
  * grouped 5-fold CV: phishing rows are grouped by scam counterparty (decoded spender/recipient, else
    `to`), benign rows by sender, so the test folds contain scammers the model never saw;
  * temporal split: train on the oldest 70% of blocks, test on the newest 30%.
It compares logistic regression, an MLP and gradient-boosted trees against the v1 synthetic model and
v1 rules, writes a report (research/REPORT.md) and exports the chosen model to model.json.

Usage: python research/train_real.py [--data research/data/dataset.csv.gz]
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score
from sklearn.model_selection import GroupKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from features import CATEGORIES, FEATURE_NAMES, TxInput, extract  # noqa: E402

TX_PER_DAY = 1_200_000  # rough Ethereum mainnet volume, to turn a false-positive rate into alerts/day


def to_input(r) -> TxInput:
    def opt_bool(v):
        return None if v == "" or pd.isna(v) else bool(int(float(v)))

    def opt_int(v):
        return None if v == "" or pd.isna(v) else int(float(v))

    return TxInput(
        value_wei=int(r["value"]), input_hex=str(r["input"]), gas=int(r["gas"]),
        gas_price_wei=int(r["gas_price"]), to=(r["to"] or None) if isinstance(r["to"], str) else None,
        nonce=int(r["nonce"]), base_fee_wei=int(r["base_fee"]) or None,
        priority_fee_wei=opt_int(r["priority_fee"]), to_is_contract=opt_bool(r["to_is_contract"]),
        target_is_contract=opt_bool(r["target_is_contract"]), target_nonce=opt_int(r["target_nonce"]),
        sender=r["from"] or None,
        to_code_size=opt_int(r.get("to_code_size", "")), target_code_size=opt_int(r.get("target_code_size", "")),
        to_block_count=opt_int(r.get("to_block_count", "")),
    )


def v1_features(t: TxInput) -> list[float]:
    """The original synthetic-era features, to score the v1 model on real data."""
    return [math.log1p(t.value_wei / 1e18), math.log1p(t.calldata_bytes), math.log(max(t.gas, 1)),
            math.log1p(t.gas_price_wei / 1e9), 1.0 if not t.to else 0.0]


def v1_model_scores(X1: np.ndarray, spec: dict) -> np.ndarray:
    h = (X1 - np.array(spec["scaler"]["mean"])) / np.array(spec["scaler"]["scale"])
    for i, (w, b) in enumerate(zip(spec["weights"], spec["biases"])):
        h = h @ np.array(w) + np.array(b)
        if i < len(spec["weights"]) - 1:
            h = np.maximum(h, 0)
    return 1 / (1 + np.exp(-np.clip(h[:, 0], -50, 50)))


def recall_at_fpr(y, p, is_control, fpr):
    """Recall at the threshold where `fpr` of random same-block traffic is flagged."""
    ctrl = np.sort(p[is_control & (y == 0)])
    thr = float(ctrl[min(len(ctrl) - 1, int(len(ctrl) * (1 - fpr)))])
    return float((p[y == 1] > thr).mean()), thr


def recall_at_precision(y, p, target):
    prec, rec, _ = precision_recall_curve(y, p)
    ok = rec[prec >= target]
    return float(ok.max()) if len(ok) else 0.0


def metrics(y, p, is_control, thr=0.8) -> dict:
    pred = p >= thr
    tp = int((pred & (y == 1)).sum()); fp = int((pred & (y == 0)).sum())
    ctrl = is_control & (y == 0)
    fpr_ctrl = float(pred[ctrl].mean()) if ctrl.any() else float("nan")
    r01 = recall_at_fpr(y, p, is_control, 0.001)[0] if ctrl.any() else float("nan")
    return {
        "recall@fpr0.1%": round(r01, 4),
        "roc_auc": round(float(roc_auc_score(y, p)), 4),
        "pr_auc": round(float(average_precision_score(y, p)), 4),
        "recall@p90": round(recall_at_precision(y, p, 0.90), 4),
        "recall@p95": round(recall_at_precision(y, p, 0.95), 4),
        f"precision@{thr}": round(tp / max(tp + fp, 1), 4),
        f"recall@{thr}": round(tp / max(int((y == 1).sum()), 1), 4),
        "fpr_random_traffic": round(fpr_ctrl, 5),
        "false_alerts_per_day": int(round(fpr_ctrl * TX_PER_DAY)) if ctrl.any() else None,
    }


def models() -> dict:
    return {
        "logreg": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0, class_weight="balanced")),
        "mlp": make_pipeline(StandardScaler(), MLPClassifier(hidden_layer_sizes=(32, 16), alpha=1e-3, max_iter=600,
                                                             early_stopping=True, random_state=0)),
        "gbdt": GradientBoostingClassifier(n_estimators=300, max_depth=3, learning_rate=0.08, subsample=0.8, random_state=0),
        "gbdt_d4": GradientBoostingClassifier(n_estimators=600, max_depth=4, learning_rate=0.05, subsample=0.8,
                                              min_samples_leaf=20, random_state=0),
        "gbdt_d5": GradientBoostingClassifier(n_estimators=900, max_depth=5, learning_rate=0.04, subsample=0.8,
                                              min_samples_leaf=30, random_state=0),
    }


def export_gbdt(clf: GradientBoostingClassifier) -> dict:
    prior = float(clf.init_.class_prior_[1])
    trees = []
    for est in clf.estimators_[:, 0]:
        t = est.tree_
        trees.append({"left": t.children_left.tolist(), "right": t.children_right.tolist(),
                      "feature": t.feature.tolist(), "threshold": [float(x) for x in t.threshold],
                      "value": [float(x) for x in t.value[:, 0, 0]]})
    return {"type": "gbdt", "init": math.log(prior / (1 - prior)), "learning_rate": clf.learning_rate, "trees": trees}


def _table(rows, cols):
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        out.append("| " + " | ".join(str(r.get(c, "")) for c in cols) + " |")
    return "\n".join(out)


def write_markdown(r, path, thr):
    cols = ["model", "recall@fpr0.1%", "roc_auc", "pr_auc", "recall@p90", f"precision@{thr}", f"recall@{thr}", "fpr_random_traffic", "false_alerts_per_day"]
    base = [{"model": k.replace("baseline_", "").replace("_", " "), **v} for k, v in r.items() if k.startswith("baseline_") and v]
    cv = [{"model": k, **v} for k, v in r["grouped_cv"].items()]
    tmp = [{"model": k, **v} for k, v in r["temporal"].items()]
    rules = [{"rule": k, **v} for k, v in sorted(r["rule_hits"].items(), key=lambda kv: -kv[1]["phishing"])]
    d = r["data"]
    parts = [
        "# Model report (generated by research/train_real.py)",
        "",
        "## Data",
        f"- {d['rows']:,} Ethereum mainnet transactions from blocks {d['blocks'][0]:,} to {d['blocks'][1]:,} (post-London, Aug 2021 onward)",
        f"- {d['phishing']:,} phishing transactions from PTXPhish (Chen et al., NDSS 2025), 11 categories",
        f"- {d['benign_ptxphish']:,} benign transactions from PTXPhish (influencer and developer wallets)",
        f"- {d['benign_same_block_controls']:,} random transactions sampled from the same blocks as the phishing ones (\"random traffic\")",
        "",
        "\"Random traffic\" is what the monitor sees all day, so its false-positive rate decides whether the monitor is usable.",
        f"`false_alerts_per_day` multiplies it by ~{TX_PER_DAY:,} mainnet transactions per day.",
        "",
        "## v1 (synthetic model + v1 rules) on real data",
        _table(base, cols),
        "",
        "## Grouped 5-fold CV (test folds contain counterparties never seen in training)",
        _table(cv, cols),
        "",
        f"## Temporal split (train on blocks <= {r['temporal_cut_block']:,}, test on later blocks)",
        _table(tmp, cols),
        "",
        f"## Threshold trade-off for the chosen model ({r['chosen']}, grouped CV)",
        _table(r["threshold_table"], ["threshold", "precision", "recall", "fpr_random_traffic", "false_alerts_per_day"]),
        "",
        f"Recall at a 1% false-positive rate on random traffic: {r['recall_at_fpr_0.01']['recall']} (threshold {r['recall_at_fpr_0.01']['threshold']}).",
        f"Recall at a 0.1% false-positive rate: {r['recall_at_fpr_0.001']['recall']} (threshold {r['recall_at_fpr_0.001']['threshold']}).",
        "",
        f"## Recall by phishing category (grouped CV, threshold {thr})",
        _table([{"category": k, "recall": v} for k, v in r["per_category_recall"].items()], ["category", "recall"]),
        "",
        "## Rules measured on the same data",
        f"A rule may alert on its own only if its weight is >= {thr}; that is allowed only for rules that fire on <= 0.1% of random traffic.",
        _table(rules, ["rule", "weight", "phishing", "recall", "benign", "fpr_random_traffic", "can_alert_alone"]),
        "",
        "The known-malicious-address rule is evaluated here for completeness, but its hits on PTXPhish are partly circular:",
        "both lists come from Etherscan labels.",
        "",
        f"## Most important features ({r['chosen']})",
        _table([{"feature": k, "importance": v} for k, v in r["feature_importance"].items()], ["feature", "importance"]),
        "",
    ]
    path.write_text("\n".join(parts), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "research" / "data" / "dataset.csv.gz"))
    ap.add_argument("--out", default=str(ROOT / "model.json"))
    ap.add_argument("--threshold", type=float, default=0.8)
    ap.add_argument("--v1-model", default=str(ROOT / "research" / "model_v1_synthetic.json"))
    ap.add_argument("--v1-rules-report", default=str(ROOT / "research" / "report_v1_rules_baseline.json"))
    args = ap.parse_args()

    df = pd.read_csv(args.data, dtype=str, keep_default_na=False)
    df["label"] = df["label"].astype(int)
    txs = [to_input(r) for _, r in df.iterrows()]
    X = np.array([extract(t) for t in txs])
    y = df["label"].to_numpy()
    is_control = (df["source"] == "control").to_numpy()
    groups = np.where(y == 1, df["target"].where(df["target"] != "", df["to"]), df["from"])
    blocks = df["block"].astype(int).to_numpy()
    print(f"rows={len(df)} phishing={y.sum()} benign={len(y) - y.sum()} (controls={is_control.sum()}) groups={len(set(groups))}")

    report: dict = {"data": {"rows": len(df), "phishing": int(y.sum()), "benign_ptxphish": int(((y == 0) & ~is_control).sum()),
                             "benign_same_block_controls": int(is_control.sum()),
                             "blocks": [int(blocks.min()), int(blocks.max())]}, "grouped_cv": {}, "temporal": {}}

    # ---- baselines: v1 synthetic model and v1 rules (current production) ----
    v1_spec = json.loads(Path(args.v1_model).read_text()) if Path(args.v1_model).exists() else None
    import rules as rules_mod
    rule_scores = np.array([1 - np.prod([1 - h.score for h in rules_mod.evaluate(t)]) for t in txs])
    if v1_spec and v1_spec.get("features", [None])[0] == "log_value_eth" and len(v1_spec["features"]) == 5:
        p_v1 = v1_model_scores(np.array([v1_features(t) for t in txs]), v1_spec)
        report["baseline_v1_model"] = metrics(y, p_v1, is_control, args.threshold)
        report["baseline_v1_combined"] = metrics(y, np.maximum(p_v1, rule_scores), is_control, args.threshold)
    if Path(args.v1_rules_report).exists():
        old = json.loads(Path(args.v1_rules_report).read_text())
        report["baseline_v1_rules"] = old.get("baseline_v1_rules")
        report["baseline_v1_combined"] = old.get("baseline_v1_combined", report.get("baseline_v1_combined"))
        report["v1_rule_hits"] = old.get("rule_hits")
    report["new_rules_only"] = metrics(y, rule_scores, is_control, args.threshold)

    n_ctrl = int(is_control.sum())
    rule_stats = {}
    for t, lab, ctrl in zip(txs, y, is_control):
        for h in rules_mod.evaluate(t):
            s = rule_stats.setdefault(h.rule, {"weight": h.score, "phishing": 0, "benign": 0, "random_traffic": 0})
            s["phishing" if lab else "benign"] += 1
            if ctrl and not lab:
                s["random_traffic"] += 1
    for s in rule_stats.values():
        s["recall"] = round(s["phishing"] / int(y.sum()), 4)
        s["fpr_random_traffic"] = round(s["random_traffic"] / n_ctrl, 5)
        s["can_alert_alone"] = s["weight"] >= args.threshold
    report["rule_hits"] = rule_stats

    # ---- grouped CV ----
    oof = {k: np.zeros(len(y)) for k in models()}
    for fold, (tr, te) in enumerate(GroupKFold(n_splits=5).split(X, y, groups)):
        for name, m in models().items():
            m.fit(X[tr], y[tr])
            oof[name][te] = m.predict_proba(X[te])[:, 1]
    for name, p in oof.items():
        report["grouped_cv"][name] = metrics(y, p, is_control, args.threshold)
        report["grouped_cv"][name + "+rules"] = metrics(y, np.maximum(p, rule_scores), is_control, args.threshold)

    # per-category recall of the best grouped model at the threshold
    best = max(oof, key=lambda k: (report["grouped_cv"][k]["recall@fpr0.1%"], report["grouped_cv"][k]["pr_auc"]))
    cat = df["category"].to_numpy()
    p_best = oof[best]
    rows = []
    for thr in (0.5, 0.7, 0.8, 0.9, 0.95, 0.98):
        m = metrics(y, p_best, is_control, thr)
        rows.append({"threshold": thr, "precision": m[f"precision@{thr}"], "recall": m[f"recall@{thr}"],
                     "fpr_random_traffic": m["fpr_random_traffic"], "false_alerts_per_day": m["false_alerts_per_day"]})
    report["threshold_table"] = rows
    ctrl_scores = np.sort(p_best[is_control & (y == 0)])
    for fpr in (0.01, 0.001):
        thr = float(ctrl_scores[min(len(ctrl_scores) - 1, int(len(ctrl_scores) * (1 - fpr)))])
        report[f"recall_at_fpr_{fpr}"] = {"threshold": round(thr, 4), "recall": round(float((p_best[y == 1] > thr).mean()), 4)}
    report["per_category_recall"] = {c: round(float((oof[best][(cat == c)] >= args.threshold).mean()), 3)
                                     for c in sorted(set(cat[y == 1]))}
    report["per_category_flag_rate_benign"] = {c: round(float((oof[best][(cat == c)] >= args.threshold).mean()), 4)
                                               for c in sorted(set(cat[y == 0]))}

    # ---- temporal split ----
    cut = np.quantile(blocks, 0.7)
    tr, te = blocks <= cut, blocks > cut
    for name, m in models().items():
        m.fit(X[tr], y[tr])
        report["temporal"][name] = metrics(y[te], m.predict_proba(X[te])[:, 1], is_control[te], args.threshold)
    report["temporal_cut_block"] = int(cut)

    # ---- final model on all data ----
    final = models()[best]
    final.fit(X, y)
    if best.startswith("gbdt"):
        spec = export_gbdt(final)
        imp = dict(zip(FEATURE_NAMES, final.feature_importances_.round(4).tolist()))
    else:
        scaler, net = final.steps[0][1], final.steps[1][1]
        if best == "logreg":
            spec = {"type": "mlp", "weights": [net.coef_.T.tolist()], "biases": [net.intercept_.tolist()]}
        else:
            spec = {"type": "mlp", "weights": [w.tolist() for w in net.coefs_], "biases": [b.tolist() for b in net.intercepts_]}
        spec["scaler"] = {"mean": scaler.mean_.tolist(), "scale": scaler.scale_.tolist()}
        imp = {}
    spec.update({
        "version": datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S"), "features": FEATURE_NAMES, "algorithm": best,
        "metrics": {**report["grouped_cv"][best], "evaluation": "grouped 5-fold CV (unseen counterparties)",
                    "data": "real: PTXPhish (NDSS 2025) + same-block mainnet controls"},
        "feature_importance": imp,
        "operating_threshold": report["recall_at_fpr_0.001"]["threshold"],
        "operating_point": {"fpr_random_traffic": 0.001, "recall": report["recall_at_fpr_0.001"]["recall"]},
        "review_threshold": report["recall_at_fpr_0.01"]["threshold"],
        "review_point": {"fpr_random_traffic": 0.01, "recall": report["recall_at_fpr_0.01"]["recall"]},
    })
    # sanity: exported model must reproduce sklearn's probabilities
    sys.path.insert(0, str(ROOT))
    from model import load_spec
    mine = np.array([load_spec(spec).predict_proba(x) for x in X[:500]])
    ref = final.predict_proba(X[:500])[:, 1]
    assert np.allclose(mine, ref, atol=1e-6), f"export mismatch {np.abs(mine - ref).max()}"
    Path(args.out).write_text(json.dumps(spec), encoding="utf-8")
    report["chosen"] = best
    report["feature_importance"] = dict(sorted(imp.items(), key=lambda kv: -kv[1])[:12])
    (ROOT / "research" / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_markdown(report, ROOT / "research" / "REPORT.md", args.threshold)
    print(json.dumps(report, indent=2))
    print(f"saved {args.out} ({best})")


if __name__ == "__main__":
    main()
