"""Method 2: CNN-BiLSTM reconstruction autoencoder, one-class on benign windows.

Input is the per-transaction sequence of a window (WINDOW x SEQ_FEATURES). A Conv1d
front end extracts local patterns, a BiLSTM encodes order into a latent vector, and an
LSTM decoder reconstructs the sequence. Reconstruction error is the anomaly score:
benign sequences reconstruct well, anomalous ones do not. Thresholds are the 98th/99.5th
percentiles of benign reconstruction error, matching the other detectors.
"""
import uuid

import numpy as np
import torch
import torch.nn as nn

from config import PCT_POINTS, calibrate
from features import SEQ_FEATURE_NAMES, window_sequences

F = len(SEQ_FEATURE_NAMES)


class _CNNBiLSTMAE(nn.Module):
    def __init__(self, n_feat=F, conv=32, hidden=32, window=10):
        super().__init__()
        self.window = window
        self.conv = nn.Sequential(nn.Conv1d(n_feat, conv, 3, padding=1), nn.ReLU())
        self.enc = nn.LSTM(conv, hidden, batch_first=True, bidirectional=True)
        self.dec = nn.LSTM(2 * hidden, hidden, batch_first=True, bidirectional=True)
        self.out = nn.Linear(2 * hidden, n_feat)

    def forward(self, x):                      # x: (B, W, F)
        h = self.conv(x.transpose(1, 2)).transpose(1, 2)
        _, (hn, _) = self.enc(h)               # hn: (2, B, hidden)
        latent = torch.cat([hn[0], hn[1]], dim=1)          # (B, 2*hidden)
        rep = latent.unsqueeze(1).repeat(1, self.window, 1)  # (B, W, 2*hidden)
        d, _ = self.dec(rep)
        return self.out(d)


class ModbusAutoencoder:
    model_id = "modbus-cnn-bilstm-ae-v1"

    def __init__(self, window=10, epochs=30, batch=128, lr=1e-3, seed=0, device=None):
        self.window, self.epochs, self.batch, self.lr, self.seed = window, epochs, batch, lr, seed
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")

    def _standardise(self, X, fit=False):
        flat = X.reshape(-1, F)
        if fit:
            self.mu = flat.mean(0)
            # floor the spread: a channel that is constant in benign data (exceptions)
            # would otherwise turn one unusual value into ~1e6 and swamp the error
            self.sd = np.maximum(flat.std(0), 1e-2)
        return ((X - self.mu) / self.sd).astype(np.float32)

    def fit(self, X_benign, calib=None):
        torch.manual_seed(self.seed); np.random.seed(self.seed)
        Xs = torch.from_numpy(self._standardise(X_benign, fit=True))
        self.net = _CNNBiLSTMAE(window=self.window).to(self.device)
        opt = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        lossf = nn.MSELoss()
        self.net.train()
        for ep in range(self.epochs):
            perm = torch.randperm(len(Xs))
            tot = 0.0
            for i in range(0, len(Xs), self.batch):
                b = Xs[perm[i:i + self.batch]].to(self.device)
                opt.zero_grad()
                loss = lossf(self.net(b), b)
                loss.backward(); opt.step()
                tot += loss.item() * len(b)
            if (ep + 1) % 5 == 0 or ep == self.epochs - 1:
                print(f"    AE epoch {ep+1:2d}  recon_mse {tot/len(Xs):.5f}")
        ref = calib if calib is not None else X_benign
        raw = self.raw_scores_array(ref)
        self.p50, self.p98, self.p995 = np.percentile(raw, [50, *PCT_POINTS])
        return self

    @torch.no_grad()
    def raw_scores_array(self, X):
        self.net.eval()
        Xs = torch.from_numpy(self._standardise(X))
        errs = np.empty(len(Xs), dtype=float)
        for i in range(0, len(Xs), 512):
            b = Xs[i:i + 512].to(self.device)
            rec = self.net(b)
            errs[i:i + len(b)] = ((rec - b) ** 2).mean(dim=(1, 2)).cpu().numpy()
        return errs

    def detect(self, meta_df, X, threshold="p98"):
        raw = self.raw_scores_array(X)           # one pass over all windows
        scores = calibrate(raw, self.p50, self.p98, self.p995)
        flag = 0.5 if threshold == "p98" else 1.0
        events = []
        for i, (_, w) in enumerate(meta_df.iterrows()):
            events.append({
                "event_id": str(uuid.uuid4()), "ts": float(w.t_start), "model_id": self.model_id,
                "src_ip": w.src_ip, "dst_ip": w.dst_ip, "protocol": "modbus",
                "score": round(float(scores[i]), 3), "is_anomaly": bool(scores[i] >= flag),
                "context": {"dominant_function_code": int(w.dominant_fc),
                            "reconstruction_error": round(float(raw[i]), 5),
                            "ground_truth": w.label},
            })
        return events