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
# Responses repeat the request's function code with start_addr == -1, so is_response
# separates them; times are log-scaled because latency and gaps are heavy-tailed.
SEQ_FEATURES = ["is_read", "is_write", "is_response", "addr", "qty",
                "log_iat_ms", "log_latency_ms", "exc"]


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


def window_features(df):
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
            # write *requests* only: a response echoes the function code with start_addr -1
            "write_requests": write_req.sum(1),
            "write_fc": np.where(write_req.any(1), fc[np.arange(len(fc)), write_req.argmax(1)], 0),
            # share of requests (responses carry start_addr -1): tells requester from responder
            "request_fraction": (addr >= 0).mean(1),
            # time of the first write request (a window can span a long pause, so
            # t_start may be minutes earlier than the write itself)
            "write_ts": np.where(write_req.any(1), ts[np.arange(len(ts)), write_req.argmax(1)], np.nan),
            "label": _labels(_win(g.label.values)),
        }))
    cols = ["t_start", "t_end", "src_ip", "dst_ip", "req_rate", "iat_std", "read_fraction",
            "write_fraction", "unique_fc", "addr_span", "mean_quantity", "latency_mean",
            "exception_rate", "dominant_fc", "write_requests", "write_fc", "request_fraction",
            "write_ts", "label"]
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=cols)


def window_sequences(df):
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
            addr < 0,
            np.where(addr < 0, 0.0, addr),
            g.quantity.values,
            np.log1p(np.clip(iat_ms, 0, None)),
            np.log1p(np.clip(g.latency_ms.values, 0, None)),
            g.exception.values,
        ]).astype(np.float32)
        seqs.append(sliding_window_view(M, (WINDOW, M.shape[1]))[::STEP, 0])
        tw, fw = _win(ts), _win(fc)
        metas.append(pd.DataFrame({
            "t_start": tw[:, 0], "t_end": tw[:, -1], "src_ip": src, "dst_ip": dst,
            "dominant_fc": _mode_smallest(fw, sorted(np.unique(fw))).astype(int),
            "label": _labels(_win(g.label.values)),
        }))
    if not seqs:
        return (pd.DataFrame(columns=["t_start", "t_end", "src_ip", "dst_ip", "dominant_fc", "label"]),
                np.zeros((0, WINDOW, len(SEQ_FEATURES)), np.float32))
    return pd.concat(metas, ignore_index=True), np.ascontiguousarray(np.concatenate(seqs))



    return baselines

# ---------------------------------------------------------------------------
# Step 1: Bidirectional token windows for Packet BERT
# ---------------------------------------------------------------------------
def window_tokens(df, window=None, step=None):
    import numpy as np
    import pandas as pd
    from config import BERT_WINDOW, BERT_STEP
    from collections import defaultdict
    if window is None:
        window = BERT_WINDOW
    if step is None:
        step = BERT_STEP
    g = df.sort_values("ts").reset_index(drop=True)
    pair_groups = {}
    for _, row in g.iterrows():
        pair = tuple(sorted((row["src_ip"], row["dst_ip"])))
        if pair not in pair_groups:
            pair_groups[pair] = []
        pair_groups[pair].append(row)
    all_windows = []
    for pair, records in pair_groups.items():
        records = sorted(records, key=lambda r: r["ts"])
        n = len(records)
        if n < 4:
            continue
        req_counts = defaultdict(int)
        for rec in records:
            if rec["start_addr"] >= 0:
                req_counts[rec["src_ip"]] += 1
        client = max(req_counts, key=req_counts.get) if req_counts else records[0]["src_ip"]
        server = [ip for ip in pair if ip != client][0]
        gaps = []
        prev_ts = None
        for rec in records:
            ts = rec["ts"]
            if prev_ts is None:
                gaps.append("start")
            else:
                gap = ts - prev_ts
                if gap < 0.001:
                    gaps.append("<1ms")
                elif gap < 0.01:
                    gaps.append("1-10ms")
                elif gap < 0.1:
                    gaps.append("10-100ms")
                elif gap < 1.0:
                    gaps.append("0.1-1s")
                else:
                    gaps.append(">=1s")
            prev_ts = ts
        n_windows = (n - window) // step + 1 if n >= window else 1
        n_windows = max(1, n_windows)
        for w in range(n_windows):
            start_idx = w * step
            end_idx = min(start_idx + window, n)
            window_records = records[start_idx:end_idx]
            if len(window_records) < window:
                pad_count = window - len(window_records)
                last_rec = window_records[-1]
                window_records = window_records + [last_rec] * pad_count
            win_ts = [r["ts"] for r in window_records]
            win_func = [r["func_code"] for r in window_records]
            win_addr = [r["start_addr"] for r in window_records]
            win_qty = [r["quantity"] for r in window_records]
            win_exc = [r["exception"] for r in window_records]
            win_gaps = gaps[start_idx:end_idx] if start_idx < len(gaps) else ["start"] * len(window_records)
            win_req_counts = defaultdict(int)
            for rec in window_records:
                if rec["start_addr"] >= 0:
                    win_req_counts[rec["src_ip"]] += 1
            win_client = max(win_req_counts, key=win_req_counts.get) if win_req_counts else window_records[0]["src_ip"]
            win_server = [ip for ip in pair if ip != win_client][0]
            fc_counts = defaultdict(int)
            for rec in window_records:
                fc_counts[rec["func_code"]] += 1
            dominant_fc = max(fc_counts, key=fc_counts.get)
            labels = [r["label"] for r in window_records]
            bad = sorted(set(labels) - {"benign"})
            if not bad:
                window_label = "benign"
            else:
                counts = {v: (np.array(labels) == v).sum() for v in bad}
                m = max(bad, key=lambda v: counts[v])
                window_label = m
            tokens = []
            for i, rec in enumerate(window_records):
                if rec["start_addr"] >= 0:
                    kind = "REQ"
                else:
                    kind = "RSP"
                fc_str = str(rec["func_code"])
                if rec["start_addr"] >= 0:
                    addr_str = str(int(rec["start_addr"]))
                else:
                    addr_str = "-"
                qty = rec["quantity"]
                if qty == 0:
                    qty_bucket = "0"
                elif qty <= 1:
                    qty_bucket = "1"
                elif qty <= 4:
                    qty_bucket = "2-4"
                elif qty <= 16:
                    qty_bucket = "5-16"
                elif qty <= 64:
                    qty_bucket = "17-64"
                else:
                    qty_bucket = "65+"
                exc_str = "EXC" if rec["exception"] == 1 else "OK"
                gap = win_gaps[i] if i < len(win_gaps) else "start"
                sender = rec["src_ip"] if rec["start_addr"] >= 0 else rec["dst_ip"]
                segment = "0" if sender == win_client else "1"
                token = f"{kind}|{fc_str}|{addr_str}|{qty_bucket}|{exc_str}|{gap}"
                tokens.append(token)
            meta = {
                "t_start": win_ts[0],
                "t_end": win_ts[-1],
                "client": win_client,
                "server": win_server,
                "dominant_fc": dominant_fc,
                "label": window_label,
            }
            all_windows.append((tokens, meta))
    return all_windows

def relabel_by_intervals(df, intervals):
    """Overwrite df.label from attack-log time windows (uniform labelling across methods)."""
    from config import label_for_ts
    df = df.copy()
    df["label"] = [label_for_ts(t, intervals) for t in df.ts.values]
    return df