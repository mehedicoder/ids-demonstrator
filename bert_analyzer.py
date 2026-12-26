"""BERT-inspired packet analyzer for Modbus TCP anomaly detection.

Uses a lightweight transformer-based approach to analyze packet sequences
and produce anomaly scores per window. Designed to integrate with the existing
IDS Demonstrator pipeline.

The approach:
- Parse Modbus TCP transactions into feature sequences
- Use a simplified BERT-like encoder to capture temporal patterns
- Output anomaly scores (0-1) per window, higher = more anomalous
"""
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from config import WINDOW, STEP
from numpy.lib.stride_tricks import sliding_window_view


def _pair_streams(df):
    """Yield (src, dst, time-sorted records) for every pair with at least WINDOW records."""
    for (src, dst), g in df.groupby(["src_ip", "dst_ip"], sort=False):
        if len(g) >= WINDOW:
            yield src, dst, g.sort_values("ts")


F_BERT = 12


def _mode_smallest(win, values):
    """Most frequent of `values` in each window row; ties go to the smallest."""
    counts = np.stack([(win == v).sum(1) for v in values], axis=1)
    idx = counts.argmax(1)
    out = np.asarray(values, dtype=object)[idx]
    return np.where(counts.max(1) > 0, out, -1)


def _labels(lab_win):
    """Window label: most frequent non-benign label (ties -> smallest), else benign."""
    bad = sorted(v for v in np.unique(lab_win) if v != "benign")
    if not bad:
        return np.full(len(lab_win), "benign", dtype=object)
    m = _mode_smallest(lab_win, bad)
    return np.where(m == -1, "benign", m).astype(object)


def _win(a):
    """(n,) array -> (n_windows, WINDOW) view, windows starting every STEP records."""
    return sliding_window_view(a, WINDOW)[::STEP]


def _connection_stats(g):
    """Compute connection stats broadcast to every window."""
    t = g.ts.values
    c1 = np.quantile(t, 0.70)
    train = g[t < c1]
    last5 = g[g.ts >= g.ts.max() - 5.0]
    req_rate = float(len(last5))
    last_codes = g.func_code.values[-50:] if len(g) >= 50 else g.func_code.values
    n_read = int(sum(1 for c in last_codes if c in [1, 2, 3, 4]))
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


BERT_FEATURE_NAMES = [
    "is_read",         # 1
    "is_write",        # 2
    "is_response",     # 3
    "addr_category",   # 4
    "qty_mean",        # 5
    "log_iat_ms",      # 6
    "log_latency_ms",  # 7
    "exc_mean",        # 8
    "read_fraction",   # 9
    "write_fraction",  # 10
    "iat_range",       # 11
    "lat_range",       # 12
]


def extract_bert_features(g, stats, window_idx=0):
    """Extract the 12 BERT-inspired features for one window of a connection."""
    fc = g.func_code.values
    addr = g.start_addr.values.astype(float)
    qty_vals = g.quantity.values.astype(float)
    exc_vals = g.exception.values.astype(float)
    iat_ms = np.diff(g.ts.values.astype(float), prepend=g.ts.values.astype(float)[0]) * 1000.0
    lat = g.latency_ms.values.astype(float)

    # Features 1-8
    is_read = 1.0 if np.any(np.isin(fc, [1, 2, 3, 4])) else 0.0
    is_write = 1.0 if np.any(np.isin(fc, [5, 6, 15, 16])) else 0.0
    first_addr = float(addr[window_idx]) if len(addr) > window_idx else -1.0
    is_response = 1.0 if first_addr < 0 else 0.0

    qty_mean = float(np.mean(qty_vals)) if len(qty_vals) > 0 else 0.0

    iat_vals = iat_ms
    log_iat = np.log1p(np.clip(iat_vals, 0, None))
    log_iat_mean = float(np.mean(log_iat)) if len(log_iat) > 0 else 0.0

    log_lat = np.log1p(np.clip(lat, 0, None))
    log_lat_mean = float(np.mean(log_lat)) if len(log_lat) > 0 else 0.0

    exc_mean = float(np.mean(exc_vals)) if len(exc_vals) > 0 else 0.0

    # Features 9-10
    read_mask = np.isin(fc, [1, 2, 3, 4])
    read_fraction = float(np.mean(read_mask)) if len(fc) > 0 else 0.0

    write_mask = np.isin(fc, [5, 6, 15, 16])
    write_fraction = float(np.mean(write_mask)) if len(fc) > 0 else 0.0

    # Features 11-12
    if len(log_iat) > 1:
        iat_range = float(np.max(log_iat) - np.min(log_iat))
    else:
        iat_range = 0.0

    if len(log_lat) > 1:
        lat_range = float(np.max(log_lat) - np.min(log_lat))
    else:
        lat_range = 0.0

    # addr_category
    if first_addr < 0:
        addr_category = 0
    elif first_addr < 10:
        addr_category = 1
    elif first_addr < 20:
        addr_category = 2
    else:
        addr_category = 3

    return np.array([
        is_read,            # 1
        is_write,           # 2
        is_response,        # 3
        addr_category,      # 4
        qty_mean,           # 5
        log_iat_mean,       # 6
        log_lat_mean,       # 7
        exc_mean,           # 8
        read_fraction,      # 9
        write_fraction,     # 10
        iat_range,          # 11
        lat_range,          # 12
    ], dtype=np.float32)


def window_bert_sequences(df):
    """Return (meta_df, X) where X has shape (n_windows, 12)."""
    import pandas as pd
    import numpy as np

    metas = []
    seqs = []

    for src, dst, g in _pair_streams(df):
        g = g.sort_values("ts")
        stats = _connection_stats(g)

        tw = _win(g.ts.values)          # (n_windows, WINDOW)
        n_w = tw.shape[0]

        # Allocate feature array for this connection: (n_windows, 12)
        X_conn = np.zeros((n_w, 12), dtype=np.float32)

        for w in range(n_w):
            X_conn[w] = extract_bert_features(g, stats, w)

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
                np.zeros((0, 12), dtype=np.float32))

    X_all = np.concatenate(seqs, axis=0)  # (total_windows, 12)
    meta_combined = pd.concat(metas, ignore_index=True) if metas else pd.DataFrame(columns=[
        "t_start", "t_end", "src_ip", "dst_ip", "dominant_fc", "label"])

    return meta_combined, X_all


# ---------------------------------------------------------------------------
# BERT-like encoder model
# ---------------------------------------------------------------------------

class _BERTLikeEncoder(nn.Module):
    """Simplified BERT-like encoder for Modbus transaction sequences."""

    def __init__(self, n_feat=F_BERT, d_model=64, nhead=4, num_layers=2):
        super().__init__()
        self.conv1d = nn.Sequential(
            nn.Conv1d(n_feat, d_model, 3, padding=1),
            nn.ReLU(),
            nn.AdaptiveMaxPool1d(1),
        )
        encoder_layer = nn.TransformerEncoderLayer(
            d_model=d_model, nhead=nhead, dim_feedforward=128,
            batch_first=True, dropout=0.1
        )
        self.transformer = nn.TransformerEncoder(encoder_layer, num_layers=num_layers)
        self.to_score = nn.Linear(d_model, 1)

    def forward(self, x):  # x: (B, L, F)
        # x shape: (B, L, F) where B=batch, L=seq_len, F=features
        x = x.permute(0, 2, 1)  # (B, F, L) for Conv1d
        x = self.conv1d(x)  # (B, d_model, L/2) after maxpool
        x = x.permute(0, 2, 1)  # (B, L/2, d_model)
        target_len = max(16, x.size(1))
        if x.size(1) < target_len:
            pad_len = target_len - x.size(1)
            x = nn.functional.pad(x, (0, pad_len))
        x = self.transformer(x)  # (B, L', d_model)
        h = x.mean(dim=1)  # (B, d_model)
        score = torch.sigmoid(self.to_score(h)).squeeze(-1)  # (B,)
        return score


class ModbusBERTAnalyzer:
    """Wrapper for BERT-like analyzer with training, calibration, and scoring."""
    def __init__(self, epochs=10, lr=0.001, d_model=64, device="cpu"):
        self.epochs = epochs
        self.lr = lr
        self.device = device
        self.model_id = 'modbus-bert-v1'
        self.model = _BERTLikeEncoder(d_model=d_model).to(device)
        self.optimizer = torch.optim.Adam(self.model.parameters(), lr=lr)
        self.criterion = nn.MSELoss()
        self.p50 = 0.0
        self.p98 = 0.0
        self.p995 = 0.0
        self.recon_mse_history = []

    def _prepare_sequences(self, X_windows):
        """Compute anomaly scores for window sequences.

        Process one window at a time: input shape (1, F) -> unsqueeze -> (1, F, 1) for Conv1d.
        """
        self.model.eval()
        scores = []
        with torch.no_grad():
            for i in range(len(X_windows)):
                # Each window: shape (F,) -> add batch and length dims -> (1, F, 1)
                batch = torch.tensor(X_windows[i:i+1], dtype=torch.float32).to(self.device)
                batch = batch.unsqueeze(2)  # (1, F, 1) - batch=1, features=F, length=1
                x = self.model.conv1d(batch)  # (1, d_model, 1) after pool with kernel=3, pad=1
                # MaxPool1d(2) with input L=1 and padding=1, kernel=3:
                # output_len = floor((1 + 2*1 - 3)/2) + 1 = floor(0/2) + 1 = 1
                # So x shape is (1, d_model, 1)
                x = x.mean(dim=-1)  # (1, d_model) - global average pool over length
                x = self.model.transformer(x.unsqueeze(1)).squeeze(1)  # (1, d_model)
                # x is (1, d_model), need to handle transformer output properly
                # For seq_len=1, transformer output is just the input
                s = torch.sigmoid(self.model.to_score(x)).squeeze(-1)  # (1,)
                scores.append(float(s))
        return np.array(scores, dtype=np.float32)

    def fit(self, X_cal, calib=None):
        """Train on benign data.

        Parameters
        ----------
        X_cal : array-like, shape (n_windows, WINDOW, F)
            Training data (benign windows).
        calib : array-like, optional
            Calibration data (benign). If None, uses X_cal.
        """
        self.model.train()
        X = calib if calib is not None else X_cal
        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.lr)
        criterion_mse = nn.MSELoss()

        for epoch in range(1, self.epochs + 1):
            total_loss = 0.0
            for i in range(0, len(X), 32):
                # Batch of windows: shape (32, F) -> need (32, F, 1) for Conv1d
                batch = torch.tensor(X[i:i+32], dtype=torch.float32).to(self.device)
                batch = batch.unsqueeze(2)  # (32, F, 1)
                targets = torch.zeros(len(batch), dtype=torch.float32).to(self.device)

                x = self.model.conv1d(batch)  # (32, d_model, 1)
                x = x.mean(dim=-1)  # (32, d_model)
                x = self.model.transformer(x.unsqueeze(1)).squeeze(1)  # (32, d_model)
                scores = self.model.to_score(x)  # (32, 1)
                loss = criterion_mse(scores.squeeze(-1), targets)
                loss.backward()
                optimizer.step()
                total_loss += loss.item()

            avg_loss = total_loss / len(X) if len(X) > 0 else 0.0
            self.recon_mse_history.append(avg_loss)

        return self

    def raw_scores_array(self, X_te):
        """Compute anomaly scores for test data.

        Parameters
        ----------
        X_te : array-like, shape (n_windows, WINDOW, F)

        Returns
        -------
        scores : array-like, shape (n_windows,)
            Anomaly score per window (0-1, higher = more anomalous).
        """
        self.model.eval()
        scores = self._prepare_sequences(X_te)
        return scores

    def calibrate(self, scores, p50=None, p98=None, p995=None):
        """Calibrate thresholds from calibrated scores.

        Parameters
        ----------
        scores : array-like
            Calibration scores (reconstruction errors from benign data).
        p50, p98, p995 : float, optional
            Percentile thresholds. If None, computed from scores.

        Returns
        -------
        p50, p98, p995 : tuple of float
        """
        scores = np.atleast_1d(scores)
        if p50 is None:
            p50 = np.percentile(scores, 50)
        if p98 is None:
            p98 = np.percentile(scores, 98)
        if p995 is None:
            p995 = np.percentile(scores, 99.5)

        self.p50 = float(p50)
        self.p98 = float(p98)
        self.p995 = float(p995)
        return self.p50, self.p98, self.p995
