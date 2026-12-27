"""Method 1 (Isolation Forest): constants, MITRE labels, and score calibration."""
import numpy as np
import pandas as pd

# --- windowing ---
WINDOW = 10          # transactions per window
WINDOW = 10          # transactions per window
BERT_WINDOW = 32     # transactions per BERT window
STEP = 5             # window stride
BERT_STEP = 16       # BERT window stride\n
# --- Modbus function codes ---
READ_FC = {1, 2, 3, 4}
WRITE_FC = {5, 6, 15, 16}

# --- aggregate features for the Isolation Forest ---
FEATURES = [
    "req_rate", "iat_std", "read_fraction", "write_fraction", "unique_fc",
    "addr_span", "mean_quantity", "latency_mean", "exception_rate",
]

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
    p50 -> 0, p98 -> 0.5, p99.5 -> 1.0."""
    raw = np.asarray(raw, dtype=float)
    lo = np.clip((raw - p50) / max(p98 - p50, 1e-9), 0, 1) * 0.5
    hi = np.clip((raw - p98) / max(p995 - p98, 1e-9), 0, 1) * 0.5
    return np.where(raw <= p98, lo, 0.5 + hi)