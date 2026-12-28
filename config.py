"""Shared constants, MITRE labels and score calibration."""
import numpy as np
import pandas as pd

# --- windowing ---
WINDOW = 10          # transactions per window
STEP = 5             # window stride when scoring
TRAIN_STEP = 1       # stride for training/calibration: every start position. With STEP, a
                     # poll cycle whose length divides it is only ever seen from one phase

# --- Modbus function codes ---
READ_FC = {1, 2, 3, 4}
WRITE_FC = {5, 6, 15, 16}

# --- aggregate features for the Isolation Forest ---
FEATURES = [
    "req_rate", "iat_std", "read_fraction", "write_fraction", "unique_fc",
    "addr_span", "mean_quantity", "latency_mean", "exception_rate",
    "unanswered_rate", "mean_copies",
]
# heavy-tailed features: the detector works on log1p of these
LOG_FEATURES = {"req_rate", "iat_std", "latency_mean"}

# --- operating points: percentiles of benign anomaly scores (from the plan) ---
PCT_POINTS = (98.0, 99.5)

# --- labelling ---
PAD_SECONDS = 2.0    # tail added to each attack window for response packets

ATTACK_TO_MITRE = {
    "port-scan": "T0846", "ip-scan": "T0846", "ddos": "T0814",
    "mitm": "T0830", "replay": "T0831", "command-injection": "T0855",
}
ATTACK_ORDER = ["port-scan", "ip-scan", "mitm", "ddos", "replay", "command-injection"]


def load_intervals(attack_log, pad=PAD_SECONDS):
    """Attack-log CSV -> list of (start, end+pad, mitre_technique)."""
    lg = pd.read_csv(attack_log, skipinitialspace=True)
    lg.columns = [c.strip() for c in lg.columns]
    out = []
    for _, a in lg.iterrows():
        cat = str(a["attack"]).strip()
        out.append((float(a["startStamp"]), float(a["endStamp"]) + pad,
                    ATTACK_TO_MITRE.get(cat, cat)))
    return out


def label_for_ts(ts, intervals):
    """MITRE technique whose window contains ts, else 'benign'."""
    for s, e, mitre in intervals:
        if s <= ts <= e:
            return mitre
    return "benign"


def calibrate(raw, p50, p98, p995):
    """Map a raw anomaly score to 0-1 so that p98 (the alert threshold) -> 0.5.
    p50 -> 0, p98 -> 0.5, p99.5 -> 1.0. The percentiles may be arrays (one per score)."""
    raw = np.asarray(raw, dtype=float)
    lo = np.clip((raw - p50) / np.maximum(p98 - p50, 1e-9), 0, 1) * 0.5
    hi = np.clip((raw - p98) / np.maximum(p995 - p98, 1e-9), 0, 1) * 0.5
    return np.where(raw < p98, lo, 0.5 + hi)


def pair_keys(meta):
    return list(zip(meta["src_ip"], meta["dst_ip"]))


class Thresholds:
    """Benign score percentiles, with a higher bar for connections that are normally noisier.

    One pooled threshold is dominated by the busiest connections, so a rare but legitimate
    one (an operator writing a setpoint every few minutes) sits above it all the time. Each
    connection therefore uses max(pooled percentile, its own benign percentile). The pooled
    value is always the minimum, and connections never seen in training use it directly."""

    def fit(self, raw_cal, keys_cal, raw_train=(), keys_train=()):
        self.p50, *pts = np.percentile(raw_cal, [50, *PCT_POINTS])
        self.pooled = np.array(pts)
        own = pd.Series(np.concatenate([np.asarray(raw_train, float), np.asarray(raw_cal, float)]))
        keys = pd.Series(list(keys_train) + list(keys_cal))
        self.own = {k: np.maximum(np.percentile(v, PCT_POINTS), self.pooled)
                    for k, v in own.groupby(keys)}
        return self

    def scores(self, raw, keys):
        t = np.array([self.own.get(k, self.pooled) for k in keys]).reshape(-1, 2)
        return calibrate(raw, self.p50, t[:, 0], t[:, 1])


def balanced_sample(meta, cap, floor, seed=0):
    """Row numbers of a training sample with at most `cap` windows per connection; rarer
    connections are repeated up to `floor`, so a model also learns what they look like."""
    rng = np.random.default_rng(seed)
    out = []
    for idx in meta.groupby(["src_ip", "dst_ip"], sort=True).indices.values():
        floor_ = min(floor, 50 * len(idx))          # do not blow up a handful of windows
        out.append(rng.permutation(idx)[:cap] if len(idx) >= floor_ else rng.choice(idx, floor_))
    return np.concatenate(out)
