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

# per-transaction channels for the sequence model.
# Times are log-scaled because latency and gaps are heavy-tailed.
SEQ_FEATURES = ["is_read", "is_write", "addr", "qty",
                "log_iat_ms", "log_latency_ms", "exc", "unanswered", "copies"]


def load_records(path):
    """Load a transaction log. Expected columns:
    ts, src_ip, dst_ip, func_code, start_addr, quantity, latency_ms, exception,
    [answered], [copies], [label]. One row per transaction (request + response)."""
    df = pd.read_csv(path)
    if (df.start_addr < 0).any():
        raise SystemExit(f"{path} has separate rows for responses (old converter). Convert the "
                         "PCAP again with icssim_to_csv.py: it now writes one row per transaction.")
    for col in ("answered", "copies"):       # absent in synthetic data: all answered, sent once
        if col not in df.columns:
            df[col] = 1
    if "label" not in df.columns:
        df["label"] = "unknown"
    return df.sort_values("ts").reset_index(drop=True)


def _pair_streams(df):
    """Yield (src, dst, time-sorted records) for every pair with at least WINDOW records."""
    for (src, dst), g in df.groupby(["src_ip", "dst_ip"], sort=False):
        if len(g) >= WINDOW:
            yield src, dst, g.sort_values("ts")


def _win(a, step=STEP):
    """(n,) array -> (n_windows, WINDOW) view, windows starting every `step` records."""
    return sliding_window_view(a, WINDOW)[::step]


def _mode_smallest(win, values):
    """Most frequent of `values` in each window row; ties go to the smallest value
    (same as pandas Series.mode().iloc[0]). Rows with none of the values -> -1."""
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


def window_features(df, step=STEP):
    parts = []
    for src, dst, g in _pair_streams(df):
        ts = _win(g.ts.values, step)
        fc = _win(g.func_code.values, step)
        addr = _win(g.start_addr.values, step)
        is_write = np.isin(fc, list(WRITE_FC))
        sorted_fc = np.sort(fc, axis=1)
        parts.append(pd.DataFrame({
            "t_start": ts[:, 0], "t_end": ts[:, -1], "src_ip": src, "dst_ip": dst,
            "req_rate": WINDOW / np.maximum(ts[:, -1] - ts[:, 0], 1e-3),
            "iat_std": np.diff(ts, axis=1).std(1),
            "read_fraction": np.isin(fc, list(READ_FC)).mean(1),
            "write_fraction": is_write.mean(1),
            "unique_fc": 1 + (np.diff(sorted_fc, axis=1) != 0).sum(1),
            "addr_span": (addr.max(1) - addr.min(1)).astype(float),
            "mean_quantity": _win(g.quantity.values, step).mean(1),
            "latency_mean": _win(g.latency_ms.values, step).mean(1),
            "exception_rate": _win(g.exception.values, step).mean(1).astype(float),
            "unanswered_rate": 1.0 - _win(g.answered.values, step).mean(1),
            "mean_copies": _win(g.copies.values, step).mean(1).astype(float),
            "dominant_fc": _mode_smallest(fc, sorted(np.unique(fc))).astype(int),
            "write_requests": is_write.sum(1),
            "write_fc": np.where(is_write.any(1), fc[np.arange(len(fc)), is_write.argmax(1)], 0),
            # time of the first write (a window can span a long pause, so t_start may be
            # minutes earlier than the write itself)
            "write_ts": np.where(is_write.any(1), ts[np.arange(len(ts)), is_write.argmax(1)], np.nan),
            "label": _labels(_win(g.label.values, step)),
        }))
    cols = ["t_start", "t_end", "src_ip", "dst_ip", "req_rate", "iat_std", "read_fraction",
            "write_fraction", "unique_fc", "addr_span", "mean_quantity", "latency_mean",
            "exception_rate", "unanswered_rate", "mean_copies", "dominant_fc", "write_requests", "write_fc", "write_ts", "label"]
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=cols)


def window_sequences(df, step=STEP):
    """Return (meta_df, X) where X has shape (n_windows, WINDOW, len(SEQ_FEATURES)).
    X is unscaled; the autoencoder standardises it."""
    metas, seqs = [], []
    for src, dst, g in _pair_streams(df):
        ts = g.ts.values
        fc = g.func_code.values
        addr = g.start_addr.values.astype(float)
        iat_ms = np.diff(ts, prepend=ts[0]) * 1000.0     # gap to the previous record of the stream
        M = np.column_stack([
            np.isin(fc, list(READ_FC)),
            np.isin(fc, list(WRITE_FC)),
            addr,
            g.quantity.values,
            np.log1p(np.clip(iat_ms, 0, None)),
            np.log1p(np.clip(g.latency_ms.values, 0, None)),
            g.exception.values,
            1 - g.answered.values,
            g.copies.values,
        ]).astype(np.float32)
        seqs.append(sliding_window_view(M, (WINDOW, M.shape[1]))[::step, 0])
        tw, fw = _win(ts, step), _win(fc, step)
        metas.append(pd.DataFrame({
            "t_start": tw[:, 0], "t_end": tw[:, -1], "src_ip": src, "dst_ip": dst,
            "dominant_fc": _mode_smallest(fw, sorted(np.unique(fw))).astype(int),
            "label": _labels(_win(g.label.values, step)),
        }))
    if not seqs:
        return (pd.DataFrame(columns=["t_start", "t_end", "src_ip", "dst_ip", "dominant_fc", "label"]),
                np.zeros((0, WINDOW, len(SEQ_FEATURES)), np.float32))
    return pd.concat(metas, ignore_index=True), np.ascontiguousarray(np.concatenate(seqs))


def relabel_by_intervals(df, intervals):
    """Overwrite df.label from attack-log time windows (uniform labelling across methods)."""
    from config import label_for_ts
    df = df.copy()
    df["label"] = [label_for_ts(t, intervals) for t in df.ts.values]
    return df
