"""End-to-end demo on transaction CSVs: train the statistical detectors on benign
traffic, then replay a labeled capture through them, after that aggregate into alerts, finally
explain with a local SLM. Writes out/alerts.jsonl .

  python run_demo.py                                  # synthetic data (generate_data.py)
  python run_demo.py --train data/benign.csv --demo data/attack.csv   # your own captures, default settings
  python run_demo.py --explain          # + local Ollama explanations
  python run_demo.py --no-autoencoder   # Isolation Forest + write rule (no autoencoder)
  python run_demo.py --no-iforest       # autoencoder + write rule (no Isolation Forest)
  python run_demo.py --allowed-writers "192.168.0.22,192.168.0.23"   # set the writers by hand

Tuning options (defaults keep the previous behaviour):
  --threshold p995      alarm at the 99.5th percentile of benign scores instead of the 98th
  --min-windows 3       drop alerts made of fewer than 3 windows (write-rule alerts are always kept)

The benign data is split by time as in evaluate.py: earliest 70% of messages train the model,
the next 15% set the thresholds, the last 15% measure false alarms on unseen benign traffic.
"""
import argparse
import os

import numpy as np

from aggregator import Aggregator, write_jsonl
from config import FEATURES, STEP, WRITE_FC, calibrate, load_intervals
from detectors import ModbusIsolationForest, ModbusWriteRule
from evaluate import _time_split
from features import SEQ_FEATURES, load_records, relabel_by_intervals, window_features, window_sequences

RULE_ID = "modbus-write-allowlist-rule"


def ae_feature_errors(ae, X):
    """Per window and feature: mean squared reconstruction error, and the largest |z| of the input."""
    import torch
    Z = ae._standardise(X)
    err = np.empty((len(Z), Z.shape[2]))
    ae.net.eval()
    with torch.no_grad():
        for i in range(0, len(Z), 1024):
            b = torch.from_numpy(Z[i:i + 1024]).to(ae.device)
            err[i:i + len(b)] = ((ae.net(b) - b) ** 2).mean(dim=1).cpu().numpy()
    return err, np.abs(Z).max(axis=1)


def ae_diagnose(err_cal, err_ben, zmax_ben, meta_ben, sd):
    """Why are benign windows flagged? Which feature carries their error, compared with calibration."""
    if not len(err_ben):
        return
    print(f"   AE diagnosis: {len(err_ben):,} benign-labelled demo windows flagged")
    top = np.bincount(err_ben.argmax(axis=1), minlength=err_ben.shape[1])
    print(f"      {'feature':10}{'train sd':>12}{'calib err':>12}{'flagged err':>13}{'max |z|':>12}{'largest in':>12}")
    for k, f in enumerate(SEQ_FEATURES):
        print(f"      {f:10}{sd[k]:12.4g}{err_cal[:, k].mean():12.4g}{err_ben[:, k].mean():13.4g}"
              f"{zmax_ben[:, k].max():12.4g}{100 * top[k] / len(err_ben):11.1f}%")
    by_conn = meta_ben.groupby(["src_ip", "dst_ip"]).size().sort_values(ascending=False).head(6)
    print("      flagged benign windows by connection: "
          + ", ".join(f"{s}->{d} {n:,}" for (s, d), n in by_conn.items()))


def feature_baselines(w, scope):
    """Normal range of each feature for one set of windows: 2nd percentile, median, 98th
    percentile. `scope` says which traffic the range comes from (shown in explanations)."""
    b = {f: {"normal_p2": round(float(w[f].quantile(0.02)), 3),
             "normal_median": round(float(w[f].median()), 3),
             "normal_p98": round(float(w[f].quantile(0.98)), 3)} for f in FEATURES}
    b["_scope"] = scope
    return b


def window_metrics(name, labels, flags, win=None):
    """Per-window false-alarm rate and per-technique detection rate.
    With `win` (windows with src_ip/dst_ip), also per technique and direction."""
    ben = labels == "benign"
    print(f"   {name}: benign windows flagged (FPR) {flags[ben].mean():.2%} of {ben.sum():,}")
    for t in sorted(set(labels) - {"benign"}):
        m = labels == t
        print(f"   {name}: {t} windows flagged {flags[m].mean():.1%} of {m.sum():,}")
    if win is not None and (~ben).any():
        df = win[["src_ip", "dst_ip"]].assign(label=labels, flag=flags)[~ben]
        print(f"   {name}: attack windows by direction")
        for (t, s, d), g in df.groupby(["label", "src_ip", "dst_ip"]):
            print(f"      {t}  {s + ' -> ' + d:32} {g.flag.mean():6.1%} of {len(g):,}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", default="data/benign.csv")
    ap.add_argument("--demo", default="data/attack.csv")
    ap.add_argument("--attack-log", default=None, help="relabel demo by ICSSIM time windows")
    ap.add_argument("--allowed-writers", default=None,
                    help="comma-separated hosts allowed to write; default: every host that "
                         "sends writes in the benign training data")
    ap.add_argument("--no-rule", action="store_true")
    ap.add_argument("--no-autoencoder", action="store_true")
    ap.add_argument("--no-iforest", action="store_true", help="skip the Isolation Forest (Method 2 + write rule only)")
    ap.add_argument("--ae-epochs", type=int, default=None,
                    help="default: 30 at --ae-train-step 5, 6 at step 1 (about the same number of weight updates)")
    ap.add_argument("--ae-train-step", type=int, default=1,
                    help="records between autoencoder training windows (1 = every alignment; 5 = the old behaviour)")
    ap.add_argument("--explain", action="store_true", help="explain high/critical alerts with the local SLM")
    ap.add_argument("--threshold", choices=["p98", "p995"], default="p98",
                    help="operating point: p98 (score >= 0.5) or p995 (score >= 1.0)")
    ap.add_argument("--min-windows", type=int, default=1,
                    help="drop alerts with fewer windows than this (write-rule alerts are kept)")
    a = ap.parse_args()
    os.makedirs("out", exist_ok=True)

    if not os.path.exists(a.train) or not os.path.exists(a.demo):
        raise SystemExit("Missing input CSVs. Run `python generate_data.py` for synthetic "
                         "data, or pass --train/--demo (see data/README.md).")

    print("1) Training on benign traffic ...")
    benign = load_records(a.train)
    # fit on 70% of the benign messages, set thresholds on another 15%, so the percentiles come
    # from windows the model has not been trained on; the last 15% measure false alarms
    tr, cal, te = _time_split(benign)
    train_w, cal_w, test_w = window_features(tr), window_features(cal), window_features(te)
    print(f"   {len(train_w)} training windows, {len(cal_w)} calibration windows, {len(test_w)} test windows")
    iforest = None
    if not a.no_iforest:
        iforest = ModbusIsolationForest().fit(train_w[FEATURES].values, calib=cal_w[FEATURES].values)
        iforest.save("out/model.joblib")
        for thr in ("p98", "p995"):
            flagged = np.mean([e["is_anomaly"] for e in iforest.detect(test_w, threshold=thr)])
            print(f"   held-out benign test windows flagged at {thr}: {100 * flagged:.2f}%")
    # normal range of each feature, overall and per connection, so explanations compare an
    # alert with the normal behaviour of its own connection
    baselines = feature_baselines(train_w, "all connections (this connection was not in the training data)")
    pair_baselines = {pair: feature_baselines(g, "this connection's training traffic")
                      for pair, g in train_w.groupby(["src_ip", "dst_ip"])}
    print(f"   per-connection baselines for {len(pair_baselines)} connections")
    # hosts that write in normal traffic are the allowed writers, unless given on the command line
    if a.allowed_writers:
        writers = [h.strip() for h in a.allowed_writers.split(",") if h.strip()]
        print(f"   allowed writers (from --allowed-writers): {', '.join(writers)}")
    else:
        counts = benign[benign.func_code.isin(WRITE_FC)].groupby("src_ip").size()
        writers = list(counts.index)
        print("   allowed writers (learned from the benign data): "
              + (", ".join(f"{h} ({n} writes)" for h, n in counts.items()) or "none"))

    ae = None
    if not a.no_autoencoder:
        from autoencoder import ModbusAutoencoder
        # Training and calibration windows start at every record (step 1), so the network sees a pause at
        # every position of a window. With step 5, a connection that polls in bursts of 5 puts its pause at
        # the same position in every window, the network learns that position, and one extra or missing
        # message later makes every window look new. Scoring keeps step 5 (the same windows as the forest).
        _, X_tr = window_sequences(tr, step=a.ae_train_step)
        _, X_cal = window_sequences(cal, step=a.ae_train_step)
        epochs = a.ae_epochs or max(1, round(30 * a.ae_train_step / STEP))   # about the same number of steps
        print(f"   autoencoder: {len(X_tr):,} training windows (step {a.ae_train_step}), {epochs} epochs")
        ae = ModbusAutoencoder(epochs=epochs).fit(X_tr, calib=X_cal)
        _, X_te = window_sequences(te)
        s_te = calibrate(ae.raw_scores_array(X_te), ae.p50, ae.p98, ae.p995)
        for thr, lim in (("p98", 0.5), ("p995", 1.0)):
            print(f"   AE held-out benign test windows flagged at {thr}: {100 * np.mean(s_te >= lim):.2f}%")

    print(f"2) Scoring demo traffic (threshold {a.threshold}) ...")
    demo = load_records(a.demo)
    if a.attack_log:
        demo = relabel_by_intervals(demo, load_intervals(a.attack_log))
    demo_w = window_features(demo)
    agg = Aggregator()

    if iforest is not None:
        ev = iforest.detect(demo_w, threshold=a.threshold)
        agg.ingest(ev)
        print(f"   {iforest.model_id}: {sum(e['is_anomaly'] for e in ev)}/{len(ev)} flagged")
        window_metrics(iforest.model_id, demo_w.label.values, np.array([e["is_anomaly"] for e in ev]), demo_w)

    if ae is not None:
        meta, X = window_sequences(demo)
        ev_ae = ae.detect(meta, X, threshold=a.threshold)
        agg.ingest(ev_ae)
        print(f"   {ae.model_id}: {sum(e['is_anomaly'] for e in ev_ae)}/{len(ev_ae)} flagged")
        flags = np.array([e["is_anomaly"] for e in ev_ae])
        window_metrics(ae.model_id, meta.label.values, flags)
        ben = flags & (meta.label.values == "benign")
        err_cal, _ = ae_feature_errors(ae, X_cal)
        err_ben, zmax_ben = ae_feature_errors(ae, X[ben])
        ae_diagnose(err_cal, err_ben, zmax_ben, meta[ben], np.asarray(ae.sd))

    if not a.no_rule:
        ev_rule = ModbusWriteRule(writers).detect(demo_w)
        agg.ingest(ev_rule)
        print(f"   write-rule: {len(ev_rule)} flagged")

    print("3) Aggregating ...")
    alerts = agg.alerts()
    if a.min_windows > 1:
        before = len(alerts)
        alerts = [al for al in alerts if al["n_events"] >= a.min_windows or RULE_ID in al["models"]]
        print(f"   min-windows {a.min_windows}: kept {len(alerts)} of {before} alerts")
    n_ben = sum(al["ground_truth"] == "benign" for al in alerts)
    print(f"   alerts: {len(alerts)} total, {n_ben} on benign-labelled traffic, {len(alerts) - n_ben} on attack-labelled")
    if a.explain:
        from collections import Counter

        from explain import build_explanation
        todo = [al for al in alerts if al["severity"] in ("high", "critical")]
        print(f"   explaining {len(todo)} high/critical alerts with the local SLM ...")
        rejected = Counter()
        for i, al in enumerate(todo, 1):
            # the alert's own connection if it was seen in training, otherwise the overall baseline
            b = pair_baselines.get((al["src_ip"], al["dst_ip"]), baselines)
            ex = build_explanation(al, use_llm=True, baselines=b)
            al["explanation"], al["explanation_source"] = ex["text"], ex["source"]
            if ex["slm_rejected"]:
                al["slm_rejected"] = ex["slm_rejected"]
                rejected[ex["slm_rejected"].split(" (")[0]] += 1
            print(f"   {i}/{len(todo)} explained", end="\r", flush=True)
        n_tpl = sum(rejected.values())
        print(f"   {len(todo)}/{len(todo)} explained: summary by the SLM for {len(todo) - n_tpl}, "
              f"by the template for {n_tpl}" + (f" ({', '.join(f'{r}: {n}' for r, n in rejected.items())})" if n_tpl else ""))
    write_jsonl(alerts, "out/alerts.jsonl")

    print(f"\n{len(alerts)} alerts -> out/alerts.jsonl\n")
    print(f"{'sev':9}{'src -> dst':30}{'models':8}{'events':8}{'hint':28}truth")
    for al in alerts:
        print(f"{al['severity']:9}{al['src_ip'] + ' -> ' + al['dst_ip']:30}"
              f"{len(al['models']):<8}{al['n_events']:<8}{al['mitre_hint']:28}{al['ground_truth']}")
        if al["explanation"]:
            print("   ", al["explanation"].replace("\n", "\n    "), "\n")


if __name__ == "__main__":
    main()