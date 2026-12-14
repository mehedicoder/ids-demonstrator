# 07 — `detectors.py` (Method 1)

Create `detectors.py` with Method 1: an Isolation Forest and an optional write-allowlist rule. Both consume `window_features` output.

## Shared event schema

Define events with these fields:

`event_id, ts, model_id, src_ip, dst_ip, protocol, score, is_anomaly, context`

- `score` must be calibrated to the range 0–1.
- `context` must always include `dominant_function_code` and `ground_truth`.
- `ground_truth` is for evaluation only and must never be shown to the SLM.

## `ModbusIsolationForest`

Set `model_id = "modbus-iforest-v1"`.

- `fit(X_benign, calib=None)`: Fit a `StandardScaler` and an `IsolationForest(n_estimators=200, random_state=0)` on benign feature windows.
  - Compute the p50, p98, and p99.5 percentiles of the raw score (`-score_samples`) using the separate calibration set when provided.
  - If no calibration set is provided, calculate percentiles from the training set and issue a warning that the resulting thresholds may be optimistic.
  - Record constant training features where `scaler.var_ == 0`; the forest cannot split on these features.
- Implement `raw_scores(win_df)` and `detect(win_df, threshold="p98"|"p995")`.
  - Return calibrated scores.
  - For each window, include the top three deviating features by absolute z-score. The scaler output is already z-scored; set constant features to zero so they are never listed.
  - Include `request_fraction` from `window_features` in event context for use by the aggregator.
- Implement `save` and `load` using joblib. Document that joblib files are pickles and only trusted files should be loaded.

## `ModbusWriteRule`

Set `model_id = "modbus-write-allowlist-rule"` and technique `T0855 Unauthorized Command`.

- Accept `allowed_writers`; strip whitespace from each allow-list entry.
- Flag windows where `write_requests > 0` and `src_ip` is not on the allow-list.
- Raise a clear error if the `write_requests` column is missing.
- For each event, set `score = 1.0`, `is_anomaly = True`, and `ts = write_ts` (the write time, not the window start).
- Include the rule text, `write_requests`, `write_function_code`, `mitre`, `dominant_function_code`, and `ground_truth` in the event context.
