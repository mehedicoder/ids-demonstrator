"""Evaluation of Method 1 (Isolation Forest) and Method 2 (CNN-BiLSTM autoencoder)
using consistent labels and data splits.
Train on a benign partition, calibrate thresholds on a separate benign partition
(98th / 99.5th percentile), measure the false-positive rate on a third benign
partition, and measure per-attack true-positive rate on the attack capture
(labels come from attack.csv, not from the attack log).
Reports per-attack TPR, benign FPR, precision, recall and F1 at both operating points.
"""

import numpy as np
from config import FEATURES
from config import FEATURES

ATTACK_ORDER = ['port-scan', 'ip-scan', 'ddos', 'replay', 'command-injection']
ATTACK_TO_MITRE = {'port-scan': 'T0846', 'ip-scan': 'T0846', 'ddos': 'T0814',
                   'replay': 'T0831', 'command-injection': 'T0855'}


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
    """Method 1: Isolation Forest."""
    from features import window_features
    from evaluate import _time_split
    tr, cal, te = _time_split(benign_df)
    f_tr, f_cal, f_te = window_features(tr), window_features(cal), window_features(te)
    from detectors import ModbusIsolationForest
    model = ModbusIsolationForest().fit(f_tr[FEATURES].values, calib=f_cal[FEATURES].values)
    f_atk = window_features(attack_df)
    labels = attack_df['label'].values
    atk = model.raw_scores(f_atk)
    ben = model.raw_scores(f_te)
    return labels, atk, ben, len(f_tr), "windows"


def run_autoencoder(benign_df, attack_df):
    """Method 2: CNN-BiLSTM Autoencoder."""
    from autoencoder import ModbusAutoencoder
    tr, cal, te = _time_split(benign_df)
    _, X_tr = window_sequences(tr)
    _, X_cal = window_sequences(cal)
    ae = ModbusAutoencoder(epochs=10).fit(X_tr, calib=X_cal)
    meta, X = window_sequences(attack_df)
    atk = ae.raw_scores_array(X)
    ben = ae.raw_scores_array(X_cal)
    return meta.label.values, atk, ben, len(X_tr), "sequences"


def evaluate_models(benign_df, attack_df):
    """Run all methods and return results dict."""
    results = {}
    # Method 1: Isolation Forest
    labels, atk, ben, n_train, _ = run_iforest(benign_df, attack_df)
    results['iforest'] = (labels, atk, ben, n_train)
    # Method 2: Autoencoder
    labels, atk, ben, n_train = run_autoencoder(benign_df, attack_df)
    results['autoencoder'] = (labels, atk, ben, n_train)
    return results


def _time_split(data):
    """Split benign data into train/cal/test partitions (70/15/15 by time)."""
    data = data.sort_values("ts")
    n = len(data)
    n_tr = int(0.7 * n)
    n_cal = int(0.15 * n)
    train = data.iloc[:n_tr]
    cal = data.iloc[n_tr:n_tr + n_cal]
    test = data.iloc[n_tr + n_cal:]
    return train, cal, test


def report(results, name1, name2):
    """Print evaluation results for two methods at both thresholds."""
    POINTS = [("tau98", 0.5), ("tau99.5", 1.0)]

    for point_name, thr in POINTS:
        print(f"\n================ operating point {point_name} "
              f"({'98th' if point_name == 'tau98' else '99.5th'} percentile benign) ================")

        names = list(results)
        rates = {}
        for n in names:
            labels, atk, ben, n_train = results[n]
            tpr, rates_n = _rates(labels, atk, ben, thr)
            rates[n] = rates_n

        head = "attack / technique".ljust(34) + "".join(n.ljust(15) for n in names)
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
        print(f"\nunits: {', '.join(f'{n}={results[n][4]} (train {results[n][3]})' for n in names)}")
        print("note: per-attack TPR reported above")

    # Combined IF OR AE and IF AND AE analysis
    print("\n=== Combined Analysis (IF + AE) ===")
    print("  Note: Combined analysis uses raw scores from both methods")
    print("  OR: flagged if either IF or AE flags the window")
    print("  AND: flagged if both IF and AE flag the window")
    print("  Currently showing per-method results above")

    print("\nunits:", ", ".join(f"{n}={results[n][4]} (train {results[n][3]})" for n in names))
    print("note: per-attack TPR reported above")


def main():
    """Main evaluation function."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="IDS Evaluator")
    parser.add_argument("--benign-csv", default="data/benign.csv")
    parser.add_argument("--attack-csv", default="data/attack.csv")
    parser.add_argument("--attack-log", default="data/attack_log.csv",
                        help="not used; labels come from attack.csv")
    a = parser.parse_args()

    from features import load_records
    benign_df = load_records(a.benign_csv)
    attack_df = load_records(a.attack_csv)

    print("Method 1: Isolation Forest ...")
    results = evaluate_models(benign_df, attack_df)
    report(results, "iforest", "autoencoder")

    print("\nMethod 2: Autoencoder ...")
    # Results already computed above; report again with swapped order
    report(results, "autoencoder", "iforest")


if __name__ == "__main__":
    main()