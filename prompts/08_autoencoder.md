# 08 — `autoencoder.py` (Method 2)

Create `autoencoder.py` implementing Method 2: a one-class CNN–BiLSTM reconstruction autoencoder in PyTorch, trained on benign windows.

Set `model_id = "modbus-cnn-bilstm-ae-v1"`. Inputs are per-transaction sequences from `window_sequences`, with shape `(WINDOW, 8)`. Derive the channel count from `SEQ_FEATURES`.

## Architecture

1. `Conv1d(8 → 32, kernel_size=3, padding=1)` followed by ReLU.
2. A BiLSTM encoder with hidden size 32. Concatenate its final forward and backward hidden states to form a 64-value latent vector.
3. Repeat the latent vector `WINDOW` times.
4. Pass it through a BiLSTM decoder with hidden size 32.
5. Apply `Linear(64 → 8)` to reconstruct the sequence.

## Training and scoring

- Standardize each channel using the benign training mean and standard deviation. Floor each standard deviation at `0.01` to prevent constant benign channels, such as exceptions, from producing extreme standardized values.
- Train using MSE reconstruction loss and Adam with `lr=1e-3`, batch size 128, and a fixed seed.
- Support an `epochs` parameter, defaulting to 30. Print training loss every five epochs.
- Use per-window mean squared reconstruction error as the raw anomaly score.
- Implement `fit(X_benign, calib=None)`. When a separate calibration set is provided, calibrate p50, p98, and p99.5 using that set.
- Implement `raw_scores_array(X)` to score inputs in batches of 512 under `torch.no_grad()`.
- Implement `detect(meta, X, threshold="p98"|"p995")`. Compute raw scores once for all windows and return events in the shared event schema. Include `reconstruction_error` and `dominant_function_code` in each event’s context.

## Evaluation caveats

Document these observed limitations:

- Thresholds calibrated on one consecutive block may not hold across the full day.
- Rare binary channels such as `is_write` (standard deviation approximately `0.046`) can be amplified roughly 22× by standardization, causing legitimate HMI write windows to receive high anomaly scores.