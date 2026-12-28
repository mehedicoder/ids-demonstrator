"""End-to-end demo on transaction CSVs: train on benign traffic, replay a labelled capture
through the detectors, aggregate into alerts, optionally explain them with a local SLM.
Writes out/alerts.jsonl.

  python run_demo.py --train data/benign.csv --demo data/attack.csv
  python run_demo.py --explain               # + local Ollama explanations
  python run_demo.py --explain-template      # + explanations without a language model
  python run_demo.py --no-autoencoder        # Isolation Forest + rules (no torch)
  python run_demo.py --allowed-writers "192.168.0.22,192.168.0.23"   # default: learned

Tuning:
  --threshold p98       more sensitive: 98th instead of 99.5th percentile of benign scores
  --min-windows 1       show every incident, also single hiccups (rule alerts are always shown)

The benign data is split by time as in evaluate.py: 70% trains, 15% sets the thresholds,
15% measures false alarms on unseen benign traffic.
"""
import argparse
import os
from collections import Counter

from aggregator import Aggregator, write_jsonl
from config import FEATURES, TRAIN_STEP, WRITE_FC, calibrate, load_intervals
from evaluate import (keep, normal_rate, rule_events, time_split, train_autoencoder, train_iforest)
from features import load_records, relabel_by_intervals, window_features, window_sequences


def feature_baselines(w, scope):
    """Normal range of each feature for one set of windows: 2nd percentile, median, 98th
    percentile. `scope` says which traffic the range comes from (shown in explanations)."""
    b = {f: {"normal_p2": round(float(w[f].quantile(0.02)), 3),
             "normal_median": round(float(w[f].median()), 3),
             "normal_p98": round(float(w[f].quantile(0.98)), 3)} for f in FEATURES}
    b["_scope"] = scope
    return b


def window_metrics(name, meta, flags):
    """Per-window detection rate by technique, and how many benign windows were flagged."""
    labels = meta.label.values
    ben = labels == "benign"
    print(f"   {name}: {flags.sum():,}/{len(flags):,} windows flagged; "
          f"benign-labelled {flags[ben].mean():.2%} of {ben.sum():,}")
    for t in sorted(set(labels) - {"benign"}):
        for (s, d), g in meta[labels == t].groupby(["src_ip", "dst_ip"]):
            print(f"      {t}  {s + ' -> ' + d:32} {flags[g.index].mean():6.1%} of {len(g):,}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", default="data/benign.csv")
    ap.add_argument("--demo", default="data/attack.csv")
    ap.add_argument("--attack-log", default=None,
                    help="relabel the demo by time window only (default: labels from the CSV, which "
                         "also take the attacker's address into account)")
    ap.add_argument("--allowed-writers", default=None,
                    help="comma-separated hosts allowed to write; default: every host that "
                         "sends writes in the benign training data")
    ap.add_argument("--no-rule", action="store_true", help="Methods 1 and 2 only, no allow-list rules")
    ap.add_argument("--no-autoencoder", action="store_true")
    ap.add_argument("--ae-epochs", type=int, default=30)
    ap.add_argument("--ae-nets", type=int, default=3, help="networks averaged in Method 2")
    ap.add_argument("--bert", action="store_true", help="add the experimental BERT analyzer (not reliable)")
    ap.add_argument("--bert-epochs", type=int, default=5)
    ap.add_argument("--explain", action="store_true", help="explain high/critical alerts with the local SLM")
    ap.add_argument("--explain-template", action="store_true", help="explain them without a language model")
    ap.add_argument("--threshold", choices=["p98", "p995"], default="p995")
    ap.add_argument("--min-windows", type=int, default=3,
                    help="drop alerts with fewer unusual windows than this (rule alerts are kept)")
    a = ap.parse_args()
    os.makedirs("out", exist_ok=True)
    if not os.path.exists(a.train) or not os.path.exists(a.demo):
        raise SystemExit("Missing input CSVs. Convert your captures with icssim_to_csv.py (see "
                         "data/README.md), or run `python generate_data.py` and pass its files.")

    print("1) Training on benign traffic ...")
    benign = load_records(a.train)
    tr, _, te = time_split(benign)
    train_w, test_w = window_features(tr, TRAIN_STEP), window_features(te)
    iforest = train_iforest(benign)
    iforest.save("out/model.joblib")
    held = iforest.scores(test_w)
    print(f"   {len(train_w):,} training windows, {len(test_w):,} held-out benign windows")
    print(f"   {iforest.model_id}: held-out benign flagged {(held >= 0.5).mean():.2%} at p98, "
          f"{(held >= 1.0).mean():.2%} at p995")
    ae = None
    if not a.no_autoencoder:
        ae = train_autoencoder(benign, epochs=a.ae_epochs, n_nets=a.ae_nets)
        held = ae.scores(*window_sequences(te))
        print(f"   {ae.model_id}: held-out benign flagged {(held >= 0.5).mean():.2%} at p98, "
              f"{(held >= 1.0).mean():.2%} at p995")
    baselines = feature_baselines(train_w, "all connections (this connection was not in the training data)")
    pair_baselines = {pair: feature_baselines(g, "this connection's training traffic")
                      for pair, g in train_w.groupby(["src_ip", "dst_ip"])}
    writers = None
    if a.allowed_writers:
        writers = [h.strip() for h in a.allowed_writers.split(",") if h.strip()]
        print(f"   allowed writers (from --allowed-writers): {', '.join(writers)}")
    else:
        counts = benign[benign.func_code.isin(WRITE_FC)].groupby("src_ip").size()
        print("   allowed writers (learned from the benign data): "
              + (", ".join(f"{h} ({n} writes)" for h, n in counts.items()) or "none"))

    print(f"2) Scoring demo traffic (threshold {a.threshold}) ...")
    demo = load_records(a.demo)
    if a.attack_log:
        demo = relabel_by_intervals(demo, load_intervals(a.attack_log))
    demo_w = window_features(demo)
    flag = 0.5 if a.threshold == "p98" else 1.0
    agg = Aggregator(normal_rate=normal_rate(train_w))
    agg.ingest(iforest.detect(demo_w, a.threshold))
    window_metrics(iforest.model_id, demo_w, iforest.scores(demo_w) >= flag)
    if ae is not None:
        meta, X = window_sequences(demo)
        agg.ingest(ae.detect(meta, X, a.threshold, contexts=iforest.contexts(demo_w)))
        window_metrics(ae.model_id, meta, ae.scores(meta, X) >= flag)
    if a.bert:
        from bert_analyzer import ModbusBERTAnalyzer, window_bert_sequences
        from detectors import make_events
        print("   BERT analyzer (experimental) ...")
        cal = time_split(benign)[1]
        bert = ModbusBERTAnalyzer(epochs=a.bert_epochs).fit(window_bert_sequences(tr)[1])
        pts = bert.calibrate(bert.raw_scores_array(window_bert_sequences(cal)[1]))
        meta_b, X_b = window_bert_sequences(demo)
        s = calibrate(bert.raw_scores_array(X_b), *pts)
        agg.ingest(make_events(bert.model_id, meta_b, s, flag, iforest.contexts(demo_w)))
        window_metrics(bert.model_id, meta_b, s >= flag)
    if not a.no_rule:
        ev = rule_events(benign, demo, writers)
        agg.ingest(ev)
        for model, n in sorted(Counter(e["model_id"] for e in ev).items()):
            print(f"   {model}: {n} time slots flagged")

    print("3) Aggregating ...")
    found = agg.alerts()
    alerts = [al for al in found if keep(al, a.min_windows)]
    print(f"   {len(alerts)} alerts shown of {len(found)} incidents (--min-windows {a.min_windows})")
    n_ben = sum(al["ground_truth"] == "benign" for al in alerts)
    print(f"   {len(alerts) - n_ben} on attack-labelled traffic, {n_ben} on benign-labelled traffic")
    if a.explain or a.explain_template:
        from explain import build_explanation
        todo = [al for al in alerts if al["severity"] in ("high", "critical")]
        print(f"   explaining {len(todo)} high/critical alerts ...")
        rejected = Counter()
        for i, al in enumerate(todo, 1):
            # the alert's own connection if it was seen in training, otherwise the overall baseline
            b = pair_baselines.get((al["src_ip"], al["dst_ip"]), baselines)
            ex = build_explanation(al, use_llm=a.explain, baselines=b)
            al["explanation"], al["explanation_source"] = ex["text"], ex["source"]
            if ex["slm_rejected"]:
                al["slm_rejected"] = ex["slm_rejected"]
                rejected[ex["slm_rejected"]] += 1
            print(f"   {i}/{len(todo)} explained", end="\r", flush=True)
        n_slm = sum(al["explanation_source"] == "slm" for al in todo)
        print(f"   {len(todo)}/{len(todo)} explained: summary by the SLM for {n_slm}, by the template for "
              f"{len(todo) - n_slm}" + "".join(f"; {r}: {n}" for r, n in rejected.items()))
    write_jsonl(alerts, "out/alerts.jsonl")

    print(f"\n{len(alerts)} alerts -> out/alerts.jsonl\n")
    print(f"{'sev':9}{'src -> dst':30}{'models':8}{'windows':9}{'hint':49}truth")
    for al in alerts:
        print(f"{al['severity']:9}{al['src_ip'] + ' -> ' + al['dst_ip']:30}"
              f"{len(al['models']):<8}{al['n_windows']:<9}{al['mitre_hint']:49}{al['ground_truth']}")
        if al["explanation"]:
            print("   ", al["explanation"].replace("\n", "\n    "), "\n")


if __name__ == "__main__":
    main()
