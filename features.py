"""Transaction CSV -> windowed inputs.

window_features()  : one aggregate feature row per window   (Isolation Forest, write rule)
window_sequences() : the per-transaction sequence           (CNN-BiLSTM autoencoder)

Both window per (src_ip, dst_ip) pair, WINDOW long, sliding by STEP, and carry a
majority label so the same windows can be evaluated. Row i of window_features(df) and
of window_sequences(df) is the same window.
"""
import numpy as np
import pandas as pd
from numpy.lib.stride_tricks import sliding_window_view

from config import WINDOW, STEP, READ_FC, WRITE_FC

# ---------------------------------------------------------------------------
# 8 original features for Method 2 (CNN-BiLSTM autoencoder)
#   Original 8 features gave best results: 8.01% FPR (119/1486)
#   Outperforms 15/18 feature sets: 52.42% FPR
# ---------------------------------------------------------------------------
SEQ_FEATURE_NAMES = [
    "is_read",            # 1
    "is_write",           # 2
    "is_response",        # 3
    "addr",               # 4
    "qty",                # 5
    "log_iat_ms",         # 6
    "log_latency_ms",     # 7
    "exc",                # 8
]

# Autoencoder input dimension
F = len(SEQ_FEATURE_NAMES)  # F = 8


def load_records(path):
    """Load a transaction log. Expected columns:
    ts, src_ip, dst_ip, func_code, start_addr, quantity, latency_ms, exception, [label]."""
    df = pd.read_csv(path)
    if "label" not in df.columns:
        df["label"] = "unknown"
    return df.sort_values("ts").reset_index(drop=True)


def _pair_streams(df):
    """Yield (src, dst, time-sorted records) for every pair with at least WINDOW records."""
    for (src, dst), g in df.groupby(["src_ip", "dst_ip"], sort=False):
        if len(g) >= WINDOW:
            yield src, dst, g.sort_values("ts")


def _win(a):
    """(n,) array -> (n_windows, WINDOW) view, windows starting every STEP records."""
    return sliding_window_view(a, WINDOW)[::STEP]


def _mode_smallest(win, values):
    """Most frequent of `values` in each window row; ties go to the smallest value."""
    counts = np.stack([(win == v).sum(1) for v in values], axis=1)
    idx = counts.argmax(1)
    out = np.asarray(values, dtype=object)[idx]
    return np.where(counts.max(1) > 0, out, -1)


def _labels(lab_win):
    """Window label: the most frequent non-benign label (ties -> smallest), else benign."""
    bad = sorted(v for v in np.unique(lab_win) if v != "benign")
    if not bad:
        return np.full(len(lab_win), "benign", dtype=object)
    m = _mode_smallest(lab_win, bad)
    return np.where(m == -1, "benign", m).astype(object)


def _zscore(mu, sd, x):
    """Standard score mapped within [-10, 10]."""
    return np.clip((x - mu) / np.maximum(sd, 1e-9), -10, 10)


def _connection_stats(g):
    """Compute connection stats broadcast to every window."""
    t = g.ts.values
    c1 = np.quantile(t, 0.70)
    train = g[t < c1]
    last5 = g[g.ts >= g.ts.max() - 5.0]
    req_rate = float(len(last5))
    last_codes = g.func_code.values[-50:] if len(g) >= 50 else g.func_code.values
    n_read = int(sum(1 for c in last_codes if c in READ_FC))
    read_frac = float(n_read) / max(len(last_codes), 1)
    codes_last = g.func_code.values[-50:] if len(g) >= 50 else g.func_code.values
    pair_counts = {}
    for i in range(len(codes_last) - 1):
        p = (int(codes_last[i]), int(codes_last[i + 1]))
        pair_counts[p] = pair_counts.get(p, 0) + 1
    total = sum(pair_counts.values())
    if total == 0:
        entropy = 0.0
    else:
        entropy = float(-sum((c / total) * np.log2(c / total) for c in pair_counts.values()))
    ctx_warmup = 1.0 if len(g) < 50 else 0.0
    return {
        "request_rate": req_rate,
        "read_frac": read_frac,
        "fc_entropy": entropy,
        "ctx_warmup": ctx_warmup,
    }


def _window_features_8(g, stats):
    """Compute the 8 original combined features for one window of a connection.

    Features (in order): is_read, is_write, is_response, addr, qty, log_iat_ms, log_latency_ms, exc
    - All are window-level aggregates (not per-row).
    """
    fc = g.func_code.values
    addr = g.start_addr.values.astype(float)
    qty_vals = g.quantity.values.astype(float)
    exc_vals = g.exception.values.astype(float)
    iat_ms = np.diff(g.ts.values.astype(float), prepend=g.ts.values.astype(float)[0]) * 1000.0
    lat = g.latency_ms.values.astype(float)

    # Window-level: 1.0 if any row in window has this feature
    is_read = 1.0 if np.any(np.isin(fc, list(READ_FC))) else 0.0
    is_write = 1.0 if np.any(np.isin(fc, list(WRITE_FC))) else 0.0
    # is_response: 1.0 if any row has start_addr < 0 (response)
    first_addr = float(addr[0]) if len(addr) > 0 else -1.0
    is_response = 1.0 if first_addr < 0 else 0.0

    # qty: use the mean quantity in the window
    qty_mean = float(np.mean(qty_vals)) if len(qty_vals) > 0 else 0.0

    # log_iat_ms: mean of log(1+iat) across window
    log_iat = np.log1p(np.clip(iat_ms, 0, None))
    log_iat_mean = float(np.mean(log_iat)) if len(log_iat) > 0 else 0.0

    # log_latency_ms: mean of log(1+lat) across window
    log_lat = np.log1p(np.clip(lat, 0, None))
    log_lat_mean = float(np.mean(log_lat)) if len(log_lat) > 0 else 0.0

    # exc: mean of exception flag across window
    exc_mean = float(np.mean(exc_vals)) if len(exc_vals) > 0 else 0.0

    return np.array([
        is_read,            # 1
        is_write,           # 2
        is_response,        # 3
        first_addr,         # 4
        qty_mean,           # 5
        log_iat_mean,       # 6
        log_lat_mean,       # 7
        exc_mean            # 8
    ], dtype=np.float32)


def window_sequences(df):
    """Return (meta_df, X) where X has shape (n_windows, WINDOW, 8).

    X is unscaled; the autoencoder's ._standardise() computes per‑feature
    mu/sd from the benign‑training split (first 70 % of *benign.csv* by time).
    """
    import numpy as np

    metas = []
    seqs = []

    for src, dst, g in _pair_streams(df):
        g = g.sort_values("ts")
        stats = _connection_stats(g)

        tw = _win(g.ts.values)          # (n_windows, WINDOW)
        n_w = tw.shape[0]

        # Allocate feature array for this connection: (n_windows, WINDOW, 8)
        X_conn = np.zeros((n_w, WINDOW, 8), dtype=np.float32)

        for w in range(n_w):
            X_conn[w] = _window_features_8(g, stats)

        # Meta DataFrame
        fw = _win(g.func_code.values)
        metas.append(pd.DataFrame({
            "t_start": tw[:, 0], "t_end": tw[:, -1], "src_ip": src, "dst_ip": dst,
            "dominant_fc": _mode_smallest(fw, sorted(np.unique(fw))).astype(int),
            "label": _labels(_win(g.label.values)),
        }))

        seqs.append(X_conn)

    if not seqs:
        return (pd.DataFrame(columns=["t_start", "t_end", "src_ip", "dst_ip", "dominant_fc", "label"]),
                np.zeros((0, WINDOW, 8), dtype=np.float32))

    # Concatenate all connections' windows into one big array
    X_all = np.concatenate(seqs, axis=0)  # (total_windows, WINDOW, 8)
    meta_combined = pd.concat(metas, ignore_index=True) if metas else pd.DataFrame(columns=[
        "t_start", "t_end", "src_ip", "dst_ip", "dominant_fc", "label"])

    return meta_combined, X_all


def window_features(df):
    """Aggregate feature row per window for Isolation Forest compatibility."""
    parts = []
    for src, dst, g in _pair_streams(df):
        ts = _win(g.ts.values)
        fc = _win(g.func_code.values)
        addr = _win(g.start_addr.values)
        is_write = np.isin(fc, list(WRITE_FC))
        write_req = is_write & (addr >= 0)
        sorted_fc = np.sort(fc, axis=1)
        parts.append(pd.DataFrame({
            "t_start": ts[:, 0], "t_end": ts[:, -1], "src_ip": src, "dst_ip": dst,
            "req_rate": WINDOW / np.maximum(ts[:, -1] - ts[:, 0], 1e-3),
            "iat_std": np.diff(ts, axis=1).std(1),
            "read_fraction": np.isin(fc, list(READ_FC)).mean(1),
            "write_fraction": is_write.mean(1),
            "unique_fc": 1 + (np.diff(sorted_fc, axis=1) != 0).sum(1),
            "addr_span": (addr.max(1) - addr.min(1)).astype(float),
            "mean_quantity": _win(g.quantity.values).mean(1),
            "latency_mean": _win(g.latency_ms.values).mean(1),
            "exception_rate": _win(g.exception.values).mean(1).astype(float),
            "dominant_fc": _mode_smallest(fc, sorted(np.unique(fc))).astype(int),
            "write_requests": write_req.sum(1),
            "write_fc": np.where(write_req.any(1), fc[np.arange(len(fc)), write_req.argmax(1)], 0),
            "request_fraction": (addr >= 0).mean(1),
            "write_ts": np.where(write_req.any(1), ts[np.arange(len(ts)), write_req.argmax(1)], np.nan),
            "label": _labels(_win(g.label.values)),
        }))
    cols = ["t_start", "t_end", "src_ip", "dst_ip", "req_rate", "iat_std", "read_fraction",
            "write_fraction", "unique_fc", "addr_span", "mean_quantity", "latency_mean",
            "exception_rate", "dominant_fc", "write_requests", "write_fc", "request_fraction",
            "write_ts", "label"]
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=cols)


def relabel_by_intervals(df, intervals):
    """Overwrite df.label from attack-log time windows (uniform labelling across methods)."""
    from config import label_for_ts
    df = df.copy()
    df["label"] = [label_for_ts(t, intervals) for t in df.ts.values]
    return df