"""Evaluation of Method 1 (Isolation Forest), Method 2 (CNN-BiLSTM autoencoder), the two
allow-list rules and the final alerts.

Benign data is split by time: first 70% trains, next 15% sets the thresholds (98th / 99.5th
percentile), last 15% measures false alarms. The attack capture is only ever scored.

Labels are the per-row labels of attack.csv (icssim_to_csv.py: log window + attacker IP/MAC).
Benign windows of the attack capture are split with the attack log:
    clean       outside every attack window: a flag here is a false alarm
    collateral  normal hosts DURING an attack: often really disturbed (a flooded PLC answers
                the HMI late), so a flag is not simply wrong and is reported separately

  python evaluate.py                          # both methods
  python evaluate.py --methods iforest        # no torch needed
  python evaluate.py --ae-seeds 0,10,20       # spread of Method 2 over seeds
"""
import argparse
import os

import numpy as np
import pandas as pd

from config import ATTACK_TO_MITRE, TRAIN_STEP, WRITE_FC
from features import load_records, window_features, window_sequences

LOG_TAIL_S = 10.0        # same tail as icssim_to_csv.GRACE_S
POINTS = [("p98", 0.5), ("p995", 1.0)]


def time_split(data):
    """Split benign data into train/calibration/test partitions (70/15/15 by time)."""
    data = data.sort_values("ts")
    n_tr, n_cal = int(0.7 * len(data)), int(0.15 * len(data))
    return data.iloc[:n_tr], data.iloc[n_tr:n_tr + n_cal], data.iloc[n_tr + n_cal:]


def load_log(path):
    """Attack log -> list of (category, technique, start, end), or [] without a log."""
    if not path or not os.path.exists(path):
        return []
    lg = pd.read_csv(path, skipinitialspace=True)
    lg.columns = [c.strip() for c in lg.columns]
    return [(c.strip(), ATTACK_TO_MITRE.get(c.strip(), c.strip()), float(s), float(e))
            for c, s, e in zip(lg.attack, lg.startStamp, lg.endStamp)]


def near_attack(meta, log):
    """True for windows that overlap an attack-log window."""
    hit = np.zeros(len(meta), dtype=bool)
    for _, _, s, e in log:
        hit |= (meta.t_end.values >= s - 1) & (meta.t_start.values <= e + LOG_TAIL_S)
    return hit


def report(results, meta, log):
    """results: name -> (scores on held-out benign windows, scores on the attack capture)."""
    labels = meta.label.values
    ben, near = labels == "benign", near_attack(meta, log)
    techniques = sorted(set(labels) - {"benign"})
    names = list(results)
    for point, thr in POINTS:
        print(f"\n=== threshold {point} ===")
        print("windows".ljust(40) + "n".rjust(8) + "".join(n.rjust(14) for n in names))

        def row(title, mask):
            print(title.ljust(40) + f"{mask.sum():8,}"
                  + "".join(f"{(results[n][1][mask] >= thr).mean():14.1%}" if mask.any()
                            else "-".rjust(14) for n in names))

        for t in techniques:
            row(f"detected: {t}", labels == t)
            srcs = sorted(set(meta.src_ip[labels == t]))
            if len(srcs) > 1:
                for s in srcs:
                    row(f"   sent as {s}", (labels == t) & (meta.src_ip.values == s))
        n_held = len(next(iter(results.values()))[0])
        print("false alarms: held-out benign".ljust(40) + f"{n_held:8,}"
              + "".join(f"{(results[n][0] >= thr).mean():14.2%}" for n in names))
        row("false alarms: clean part of capture", ben & ~near)
        row("flagged: normal hosts during attacks", ben & near)
        stats = {}
        for n in names:
            f = results[n][1] >= thr
            tp, fp, fn = (f & ~ben).sum(), (f & ben & ~near).sum(), (~f & ~ben).sum()
            pr, rc = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
            macro = np.mean([f[labels == t].mean() for t in techniques]) if techniques else 0
            stats[n] = (pr, rc, 2 * pr * rc / max(pr + rc, 1e-9), macro)
        for i, m in enumerate(["precision", "recall", "F1", "macro recall (mean of techniques)"]):
            print(m.ljust(48) + "".join(f"{stats[n][i]:14.3f}" for n in names))
    print("\nPrecision/recall/F1 are dominated by the DoS windows; macro recall is not.")
    print("Precision and F1 leave out normal hosts during attacks (see the module docstring).")


def keep(alert, min_windows=3):
    """Alerts worth showing: a rule fired, or enough windows were unusual. One spike already
    marks two overlapping windows, so fewer than three is a single hiccup."""
    return "rules" in alert["evidence"] or alert["n_windows"] >= min_windows


def alert_report(alerts, log, hours):
    """Incident level: what an operator would see."""
    alerts = [a for a in alerts if keep(a)]
    urgent = [a for a in alerts if a["severity"] in ("high", "critical")]
    print(f"\n=== alerts: {len(alerts)} in {hours:.1f} h, {len(urgent)} high/critical ===")
    for sev in ("critical", "high", "medium", "low"):
        s = [a for a in alerts if a["severity"] == sev]
        away = [a for a in s if a["ground_truth"] == "benign" and not any(
            a["last_seen"] >= b - 1 and a["first_seen"] <= e + LOG_TAIL_S for *_, b, e in log)]
        print(f"   {sev:9} {len(s):4}   with attack traffic {sum(a['ground_truth'] != 'benign' for a in s):3}"
              f"   false alarms {len(away):4} ({len(away) / hours:.1f}/h)")
    for cat, tech, s, e in log:
        hits = [a for a in urgent if a["ground_truth"] != "benign"
                and a["last_seen"] >= s - 1 and a["first_seen"] <= e + LOG_TAIL_S]
        hints = sorted({a["mitre_hint"].split()[0] for a in hits})
        verdict = ("no high/critical alert" if not hits else
                   f"{len(hits)} high/critical alert(s), hint {', '.join(hints)}"
                   + ("" if tech in hints else f"  (expected {tech})"))
        print(f"   {cat:18} {tech}  {verdict}")


def train_iforest(benign_df, seed=0):
    from detectors import ModbusIsolationForest
    tr, cal, _ = time_split(benign_df)
    return ModbusIsolationForest(seed).fit(window_features(tr, TRAIN_STEP), window_features(cal, TRAIN_STEP))


def train_autoencoder(benign_df, verbose=True, **kw):
    from autoencoder import ModbusAutoencoder
    tr, cal, _ = time_split(benign_df)
    return ModbusAutoencoder(**kw).fit(*window_sequences(tr, TRAIN_STEP),
                                       *window_sequences(cal, TRAIN_STEP), verbose=verbose)


def rule_events(benign_df, df, allowed_writers=None):
    """Events of both rules. Allowed writers default to the hosts that write in benign data."""
    from detectors import ModbusConnectionRule, ModbusWriteRule
    writers = allowed_writers or set(benign_df.src_ip[benign_df.func_code.isin(WRITE_FC)])
    return ModbusWriteRule(writers).detect(df) + ModbusConnectionRule().fit(benign_df).detect(df)


def normal_rate(benign_w):
    """Highest normal request rate: 99.9th percentile of the benign windows."""
    return float(benign_w.req_rate.quantile(0.999))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--benign-csv", default="data/benign.csv")
    ap.add_argument("--attack-csv", default="data/attack.csv")
    ap.add_argument("--attack-log", default="data/attack_log.csv")
    ap.add_argument("--methods", default="iforest,autoencoder")
    ap.add_argument("--ae-epochs", type=int, default=30)
    ap.add_argument("--ae-seeds", default="0", help="comma-separated; one column per seed")
    a = ap.parse_args()
    methods = [m.strip() for m in a.methods.split(",") if m.strip()]
    if set(methods) - {"iforest", "autoencoder"}:
        ap.error("--methods takes iforest and/or autoencoder")

    benign, attack = load_records(a.benign_csv), load_records(a.attack_csv)
    log = load_log(a.attack_log)
    # a log from another capture would silently spoil the clean/collateral split
    log_ok = [r for r in log if r[3] >= attack.ts.min() and r[2] <= attack.ts.max()]
    if len(log_ok) < len(log):
        print(f"WARNING: {len(log) - len(log_ok)} attack-log rows lie outside the capture and are ignored.")
    log = log_ok
    held = time_split(benign)[2]
    held_w, atk_w = window_features(held), window_features(attack)
    results, events = {}, []

    forest = None
    if "iforest" in methods:
        print("Method 1: Isolation Forest ...")
        forest = train_iforest(benign)
        results["iforest"] = forest.scores(held_w), forest.scores(atk_w)
        events += forest.detect(atk_w, "p995")
    if "autoencoder" in methods:
        (hm, hX), (am, aX) = window_sequences(held), window_sequences(attack)
        seeds = [int(s) for s in a.ae_seeds.split(",")]
        for i, seed in enumerate(seeds):
            print(f"Method 2: autoencoder, seed {seed} ...")
            ae = train_autoencoder(benign, epochs=a.ae_epochs, seed=seed, verbose=len(seeds) == 1)
            results["autoencoder" if len(seeds) == 1 else f"ae seed {seed}"] = ae.scores(hm, hX), ae.scores(am, aX)
            if i == 0:
                events += ae.detect(am, aX, "p995", contexts=forest.contexts(atk_w) if forest else None)
    if len(results) == 2 and len(methods) == 2:
        (h1, a1), (h2, a2) = results.values()
        results["either"] = np.maximum(h1, h2), np.maximum(a1, a2)
        results["both"] = np.minimum(h1, h2), np.minimum(a1, a2)
    report(results, atk_w, log)

    blind = [f"{c} at {s:.0f}" for c, t, s, e in log
             if not ((attack.label == t) & attack.ts.between(s, e + LOG_TAIL_S)).any()]
    if blind:
        print("\nAttack-log rows without a single Modbus transaction (invisible to every method here): "
              + ", ".join(blind))

    from aggregator import Aggregator
    agg = Aggregator(normal_rate=normal_rate(window_features(time_split(benign)[0])))
    agg.ingest(events + rule_events(benign, attack))
    alerts = agg.alerts()
    alert_report(alerts, log, (attack.ts.max() - attack.ts.min()) / 3600)


if __name__ == "__main__":
    main()
