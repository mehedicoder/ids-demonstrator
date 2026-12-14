"""Method 3: protocol-aware transformer, one-class MLM anomaly detection.

Pre-trains a compact BERT-style encoder on benign Modbus sessions with masked-token
modelling, then scores a session by its masked-prediction error (pseudo-perplexity).
Thresholds are the 98th/99.5th percentiles of benign scores. Bui-style tokenisation
(tokenizer.py) + LogBERT-style scoring.
"""
import numpy as np
import torch
import torch.nn as nn

from tokenizer import SPECIAL


class ModbusBERT(nn.Module):
    def __init__(self, vocab_size, pad_id, d=128, nhead=8, layers=4, ff=256, max_len=128):
        super().__init__()
        self.pad_id = pad_id
        self.tok = nn.Embedding(vocab_size, d, padding_idx=pad_id)
        self.pos = nn.Embedding(max_len, d)
        enc = nn.TransformerEncoderLayer(d, nhead, ff, dropout=0.1, batch_first=True)
        self.encoder = nn.TransformerEncoder(enc, layers)
        self.norm = nn.LayerNorm(d)
        self.head = nn.Linear(d, vocab_size)

    def forward(self, ids):
        pos = torch.arange(ids.size(1), device=ids.device).unsqueeze(0)
        h = self.tok(ids) + self.pos(pos)
        h = self.encoder(h, src_key_padding_mask=(ids == self.pad_id))
        return self.head(self.norm(h))


def _mask(ids, vocab, mask_prob=0.15, rng=None):
    rng = rng or np.random
    mask_id = vocab["[MASK]"]
    specials = {vocab[s] for s in SPECIAL}
    inp, labels = ids.clone(), torch.full_like(ids, -100)
    arr = ids.numpy()
    for r in range(arr.shape[0]):
        cand = [c for c in range(arr.shape[1]) if arr[r, c] not in specials]
        if not cand:
            continue
        k = max(1, int(round(len(cand) * mask_prob)))
        for c in rng.choice(cand, size=k, replace=False):
            labels[r, c] = ids[r, c]
            inp[r, c] = mask_id
    return inp, labels


def train(model, train_ids, val_ids, vocab, epochs, batch, lr, device, patience=4):
    opt = torch.optim.AdamW(model.parameters(), lr=lr)
    lossf = nn.CrossEntropyLoss(ignore_index=-100)
    V = model.head.out_features
    best, best_state, bad = 1e9, None, 0
    for ep in range(1, epochs + 1):
        model.train()
        perm = torch.randperm(len(train_ids))
        tot = 0.0
        for i in range(0, len(train_ids), batch):
            b = train_ids[perm[i:i + batch]]
            inp, lab = _mask(b, vocab)
            loss = lossf(model(inp.to(device)).view(-1, V), lab.to(device).view(-1))
            opt.zero_grad(); loss.backward(); opt.step()
            tot += loss.item() * len(b)
        model.eval()
        with torch.no_grad():
            vinp, vlab = _mask(val_ids, vocab, rng=np.random.RandomState(0))
            vloss = lossf(model(vinp.to(device)).view(-1, V), vlab.to(device).view(-1)).item()
        print(f"    BERT epoch {ep:2d}  train {tot/len(train_ids):.4f}  "
              f"val {vloss:.4f}  val_ppl {np.exp(vloss):.3f}")
        if vloss < best - 1e-4:
            best, best_state, bad = vloss, {k: v.cpu().clone() for k, v in model.state_dict().items()}, 0
        else:
            bad += 1
            if bad >= patience:
                print("    early stop"); break
    if best_state:
        model.load_state_dict(best_state)
    return model


@torch.no_grad()
def anomaly_scores(model, ids, vocab, device, batch=256):
    """Mask each content token once, average the negative log-likelihood per session."""
    model.eval()
    mask_id = vocab["[MASK]"]
    specials = {vocab[s] for s in SPECIAL}
    lossf = nn.CrossEntropyLoss(reduction="none")
    ids = torch.as_tensor(ids)
    n, length = ids.shape
    arr = ids.numpy()
    content = np.ones((n, length), bool)
    for sp in specials:
        content &= (arr != sp)
    nll, cnt = np.zeros(n), np.zeros(n)
    for i in range(0, n, batch):
        b = ids[i:i + batch].to(device)
        bc = content[i:i + batch]
        for j in range(length):
            col = bc[:, j]
            if not col.any():
                continue
            inp = b.clone(); inp[:, j] = mask_id
            loss_j = lossf(model(inp)[:, j, :], b[:, j]).cpu().numpy()
            nll[i:i + b.size(0)][col] += loss_j[col]
            cnt[i:i + b.size(0)][col] += 1
    return nll / np.maximum(cnt, 1)
