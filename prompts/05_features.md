# 05 - `features.py`

Create `features.py` to turn a transaction CSV into model inputs. Window each directed
`(src_ip, dst_ip)` pair separately: `WINDOW` transactions, sliding by `step`. Pairs with fewer
records give no window. Use NumPy sliding windows, no per-window loops (200,000+ windows).

## `load_records(path)`
Sort by time. Missing `answered` or `copies` -> 1, missing `label` -> `unknown`. Stop with a
clear message if any `start_addr < 0`: that is the old format with separate response rows.

## `window_features(df, step=STEP)`: one row per window
- `t_start, t_end, src_ip, dst_ip` and the columns in `FEATURES`:
  - `req_rate` = WINDOW / max(duration, 1 ms); `iat_std` = std of the gaps (s)
  - `read_fraction, write_fraction, unique_fc, addr_span` (max - min address)
  - `mean_quantity, latency_mean, exception_rate, mean_copies` = means
  - `unanswered_rate` = 1 - mean of `answered`
- Not model inputs: `dominant_fc` (ties: smallest), `write_requests`, `write_fc` and
  `write_ts` of the first write (0 / NaN if none), `label` (most frequent non-benign label,
  ties: smallest; `benign` only if all records are)

## `window_sequences(df, step=STEP)`: returns `(meta, X)`
Exactly the same windows in the same order. `X` is float32, unscaled, `(n, WINDOW, 9)`, with
channels `SEQ_FEATURES`: `is_read, is_write, addr, qty, log_iat_ms, log_latency_ms, exc,
unanswered, copies`. Times are log1p of milliseconds. `meta` holds the times, IPs,
`dominant_fc` and `label`.

## `relabel_by_intervals(df, intervals)`
Overwrite the labels using attack log time windows only.

Test: both window functions return the same windows in the same order.
