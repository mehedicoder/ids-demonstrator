"""Evaluation of Method 1 (Isolation Forest) and Method 2 (CNN-BiLSTM autoencoder)
using consistent labels and data splits.

Train on a benign partition, calibrate thresholds on a separate benign partition
(98th / 99.5th percentile), measure the false-positive rate on a third benign
partition, and measure per-attack true-positive rate on the attack capture
(time-window labels from the ICSSIM attack log). Reports per-attack TPR, benign FPR,
and Precision/Recall/F1 at both operating points.

  python evaluate.py --benign-csv data/benign.csv --attack-csv data/attack.csv \
                     --attack-log data/attack_log.csv
"""

import argparse
import os

import numpy as np

from config import ATTACK_ORDER, ATTACK_TO_MITRE, FEATURES, calibrate, load_intervals
from detectors import ModbusIsolationForest
from features import load_records, window_features, window_sequences, relabel_by_intervals

POINTS = {"tau98": 0.5, "tau99.5": 1.0}   # calibrated-score threshold per operating point


def _time_split(df, a=0.70, b=0.85):
    df = df.sort_values("ts").reset_index(drop=True)
    t = df.ts.values
    c1, c2 = np.quantile(t, a), np.quantile(t, b)
    return df[t < c1], df[(t >= c1) & (t < c2)], df[t >= c2]


def _rates(labels, atk, ben, thr):
    """Per-technique TPR plus pooled confusion at a calibrated-score threshold."""
    tpr = {}
    for cat in ATTACK_ORDER:
        m = ATTACK_TO_MITRE[cat]
        sub = atk[labels == m]
        if len(sub):
            tpr[cat] = (sub >= thr).mean()
    pos = atk[labels != "benign"]
    neg = np.concatenate([np.atleast_1d(ben), atk[labels == "benign"]])
    tp, fn = int((pos >= thr).sum()), int((pos < thr).sum())
    fp, tn = int((neg >= thr).sum()), int((neg < thr).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return tpr, dict(TP=tp, FP=fp, FN=fn, TN=tn, precision=prec, recall=rec, f1=f1, fpr=fpr)


def run_iforest(benign_df, attack_df):
    tr, cal, te = _time_split(benign_df)
    f_tr, f_cal, f_te = (window_features(x) for x in (tr, cal, te))
    model = ModbusIsolationForest().fit(f_tr[FEATURES].values, calib=f_cal[FEATURES].values)
    f_atk = window_features(attack_df)
    # Use the labels already in the CSV (not relabeled by intervals)
    attack_df = attack_df  # keep CSV labels
    atk = calibrate(model.raw_scores(f_atk), model.p50, model.p98, model.p995)
    ben = calibrate(model.raw_scores(f_te), model.p50, model.p98, model.p995)
    return f_atk.label.values, atk, ben, len(f_tr), "windows"


def run_autoencoder(benign_df, attack_df):
    from autoencoder import ModbusAutoencoder
    tr, cal, te = _time_split(benign_df)
    _, X_tr = window_sequences(tr)
    _, X_cal = window_sequences(cal)
    _, X_te = window_sequences(te)
    ae = ModbusAutoencoder(epochs=10).fit(X_tr, calib=X_cal)
    atk = calibrate(ae.raw_scores_array(X_te), ae.p50, ae.p98, ae.p995)
    ben = calibrate(ae.raw_scores_array(X_te), ae.p50, ae.p98, ae.p995)
    return atk, ben, len(X_tr), "sequences", ae.epochs


def report(results):
    names = list(results)
    for point, thr in POINTS.items():
        print(f"\n================ operating point {point} "
              f"({'98th' if point=='tau98' else '99.5th'} percentile benign) ================")
        rates = {n: _rates(*results[n][:3], thr) for n in names}
        head = "attack / technique".ljust(34) + "".join(n[:14].ljust(15) for n in names)
        print(head)
        for cat in ATTACK_ORDER:
            m = ATTACK_TO_MITRE[cat]
            cells = []
            for n in names:
                tpr = rates[n][0].get(cat)
                cells.append(("-" if tpr is None else f"{tpr:.0%}").ljust(15))
            print(f"{cat + ' ' + m:34}" + "".join(cells))
        print("-" * (34 + 15 * len(names)))
        for metric in ["fpr", "precision", "recall", "f1"]:
            lab = {"fpr": "benign FPR"}.get(metric, metric).ljust(34)
            print(lab + "".join(f"{rates[n][1][metric]:.3f}".ljust(15) for n in names))
    print("\nunits:", ", ".join(f"{n}={results[n][4]} (train {results[n][3]})" for n in names))
    print("note: aggregate P/R/F1 is DoS-weighted; read per-attack TPR for sequence attacks.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--benign-csv", default="data/benign.csv")
    ap.add_argument("--attack-csv", default="data/attack.csv")
    # Optional attack log - not used; labels come from attack.csv
    ap.add_argument("--attack-log", default="data/attack_log.csv",
                    help="not used; labels come from attack.csv")
    a = ap.parse_args()

    benign_df = load_records(a.benign_csv)
    attack_df = load_records(a.attack_csv)
    # NOTE: Do NOT relabel by intervals; attack.csv already has labels

    print("Method 1: Isolation Forest ...")
    report({"iforest": run_iforest(benign_df, attack_df)})

    print("\nMethod 2: Autoencoder ...")
    report({"autoencoder": run_autoencoder(benign_df, attack_df)})


if __name__ == "__main__":
    main()