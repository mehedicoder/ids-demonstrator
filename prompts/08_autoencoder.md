# 08 - `autoencoder.py` (Method 2)

Create a one-class CNN-BiLSTM reconstruction autoencoder in PyTorch,
`model_id = "modbus-cnn-bilstm-ae-v2"`. Input: `window_sequences`, shape `(WINDOW, 9)`; take
the channel count from `SEQ_FEATURES`.

## Network
1. `Conv1d(9 -> 32, kernel 3, padding 1)` and ReLU
2. BiLSTM encoder, hidden 32; join both final states into a 64-value latent vector
3. Repeat it `WINDOW` times, BiLSTM decoder (hidden 32), `Linear(64 -> 9)`

## Training: `fit(meta_tr, X_tr, meta_cal, X_cal)`
- Standardise per channel. Floor the spread at 0.5 for log times and 0.1 for the others, so
  sub-millisecond jitter does not become a large error.
- Train on a `balanced_sample` (cap 6000 per connection, floor 1000), so rare operator writes
  are learned too.
- MSE loss, Adam `lr=1e-3`, batch 128, 30 epochs.
- Train 3 networks with different seeds and average them. A single network's replay detection
  ranged from 48% to 99% depending on its seed.

## Scoring
- Raw score: window MSE of each network divided by its median on calibration data, then
  averaged (1 = typical benign window).
- `Thresholds` from calibration and training scores, as in Method 1.
- `raw_scores(X)`, `scores(meta, X)`, `detect(meta, X, threshold, contexts=None)`. With
  `contexts` from Method 1, events carry readable evidence; add `reconstruction_error`.
- Score in batches of 1024 under `torch.no_grad()`.

Report results over several seeds, never from one good run.
