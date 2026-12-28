# 01 - `config.py`

Create `config.py` with the constants and threshold code shared by all scripts.

## Constants
- `WINDOW = 10` transactions, `STEP = 5` (stride for scoring), `TRAIN_STEP = 1` (
   step size for training and calibration). Explain that with a step size of 5, a poll cycle 
  containing 5 requests always appears in the same alignment during training. 
  A capture that begins at a different point in the cycle shifts that alignment, so it can look anomalous.
- `READ_FC = {1,2,3,4}`, `WRITE_FC = {5,6,15,16}`, `PCT_POINTS = (98.0, 99.5)`
- `FEATURES`, in order: `req_rate, iat_std, read_fraction, write_fraction, unique_fc,
  addr_span, mean_quantity, latency_mean, exception_rate, unanswered_rate, mean_copies`
- `LOG_FEATURES = {req_rate, iat_std, latency_mean}`: heavy-tailed, used as log1p
- `PAD_SECONDS = 2.0`, `ATTACK_TO_MITRE`, `ATTACK_ORDER` (the six categories from ICSSIM)

## Functions
- `load_intervals(attack_log, pad)`: list of `(start, end + pad, technique)`; strip
  whitespace, keep unknown attack names unchanged.
- `label_for_ts(ts, intervals)`: first technique containing `ts` (inclusive), else `benign`.
- `calibrate(raw, p50, p98, p995)`: piecewise linear, p50 -> 0, p98 -> 0.5, p99.5 -> 1.0,
  clipped. Percentiles may be arrays, one per score. It is a percentile scale, not a
  probability, and it saturates at 1.0.
- `pair_keys(meta)`: list of `(src_ip, dst_ip)`.
- `balanced_sample(meta, cap, floor, seed)`: row numbers with at most `cap` windows per
  connection and repeat rarer connections up to `min(floor, 50 x their count)`.

## Class `Thresholds`
- `fit(raw_cal, keys_cal, raw_train, keys_train)`: pooled percentiles from the calibration
  scores, and each connection's own percentiles from both sets.
- `scores(raw, keys)`: calibrate with max(pooled, own) per connection; connections not seen
  in training use the pooled values. This stops rare operator writes from always alarming.
