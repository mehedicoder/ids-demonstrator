"""Method 2: CNN-BiLSTM reconstruction autoencoder, one-class on benign windows.

Input is the per-transaction sequence of a window (WINDOW x SEQ_FEATURES). A Conv1d
front end extracts local patterns, a BiLSTM encodes order into a latent vector, and an
LSTM decoder reconstructs the sequence. Reconstruction error is the anomaly score:
benign sequences reconstruct well, anomalous ones do not.

Several networks with different seeds are averaged: how well one network separates subtle
sequence changes (a replay's slightly different timing) depends a lot on its seed.
"""
import numpy as np
import torch
import torch.nn as nn

from config import WINDOW, Thresholds, balanced_sample, pair_keys
from detectors import make_events
from features import SEQ_FEATURES

F = len(SEQ_FEATURES)
# Smallest spread per channel. Without it a channel that hardly varies in benign data turns
# a tiny change into a huge error. For the log-scaled times, 0.5 means that differences
# below a factor of about 1.6 are treated as jitter.
SD_FLOOR = np.array([0.5 if f.startswith("log_") else 0.1 for f in SEQ_FEATURES], np.float32)


class _CNNBiLSTMAE(nn.Module):
    def __init__(self, n_feat=F, conv=32, hidden=32, window=WINDOW):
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
    model_id = "modbus-cnn-bilstm-ae-v2"

    def __init__(self, epochs=30, batch=128, lr=1e-3, seed=0, n_nets=3, cap=6000, device=None):
        self.epochs, self.batch, self.lr, self.seed = epochs, batch, lr, seed
        self.n_nets, self.cap = n_nets, cap       # networks averaged; training windows per connection
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")

    def _standardise(self, X):
        return ((X - self.mu) / self.sd).astype(np.float32)

    def _train_net(self, Xs, seed, verbose):
        torch.manual_seed(seed)
        net = _CNNBiLSTMAE().to(self.device)
        opt = torch.optim.Adam(net.parameters(), lr=self.lr)
        lossf = nn.MSELoss()
        net.train()
        for ep in range(self.epochs):
            perm = torch.randperm(len(Xs))
            tot = 0.0
            for i in range(0, len(Xs), self.batch):
                b = Xs[perm[i:i + self.batch]].to(self.device)
                opt.zero_grad()
                loss = lossf(net(b), b)
                loss.backward()
                opt.step()
                tot += loss.item() * len(b)
            if verbose and ((ep + 1) % 10 == 0 or ep == self.epochs - 1):
                print(f"    AE net {seed - self.seed + 1}/{self.n_nets} epoch {ep+1:2d}  "
                      f"recon_mse {tot/len(Xs):.5f}", flush=True)
        return net.eval()

    def fit(self, meta_tr, X_tr, meta_cal, X_cal, verbose=True):
        """Both parts are window_sequences() output of two separate benign periods."""
        flat = X_tr.reshape(-1, F)
        self.mu, self.sd = flat.mean(0), np.maximum(flat.std(0), SD_FLOOR)
        sample = balanced_sample(meta_tr, cap=self.cap, floor=self.cap // 6, seed=self.seed)
        Xs = torch.from_numpy(self._standardise(X_tr[sample]))
        self.nets = [self._train_net(Xs, self.seed + k, verbose) for k in range(self.n_nets)]
        # put every network's error on the same scale before averaging
        self.scale = [1.0] * self.n_nets
        self.scale = [float(np.median(e)) + 1e-9 for e in self._errors(X_cal)]
        self.thresholds = Thresholds().fit(self.raw_scores(X_cal), pair_keys(meta_cal),
                                           self.raw_scores(X_tr), pair_keys(meta_tr))
        return self

    @torch.no_grad()
    def _errors(self, X):
        Xs = torch.from_numpy(self._standardise(X))
        errs = np.empty((self.n_nets, len(Xs)))
        for i in range(0, len(Xs), 1024):
            b = Xs[i:i + 1024].to(self.device)
            for k, net in enumerate(self.nets):
                errs[k, i:i + len(b)] = ((net(b) - b) ** 2).mean(dim=(1, 2)).cpu().numpy()
        return errs

    def raw_scores(self, X):
        """Reconstruction error relative to the median benign window (1 = typical)."""
        return (self._errors(X) / np.array(self.scale)[:, None]).mean(0)

    def scores(self, meta, X):
        return self.thresholds.scores(self.raw_scores(X), pair_keys(meta))

    def detect(self, meta, X, threshold="p98", contexts=None):
        """`contexts` (ModbusIsolationForest.contexts of the same windows) adds readable
        evidence: a reconstruction error alone tells an operator nothing."""
        raw = self.raw_scores(X)
        scores = self.thresholds.scores(raw, pair_keys(meta))

        def ctx(i):
            c = contexts(i) if contexts else {"dominant_function_code": int(meta.dominant_fc.iloc[i]),
                                              "ground_truth": meta.label.iloc[i]}
            return {**c, "reconstruction_error": round(float(raw[i]), 2)}
        return make_events(self.model_id, meta, scores, 0.5 if threshold == "p98" else 1.0, ctx)
