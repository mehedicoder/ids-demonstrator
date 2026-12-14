# 05 — `features.py`

Create `features.py` to convert a transaction CSV into windowed inputs. Process each directed `(src_ip, dst_ip)` pair independently. Create windows of `WINDOW` transactions, sliding by `STEP`; pairs with fewer than `WINDOW` records produce no windows.

Real captures may produce approximately 200,000 windows, so vectorize window creation with NumPy sliding windows. Do not use per-window `iloc` loops.

## Functions

### `load_records(path)`

Read the transaction CSV, sort records by time, and add a `label` column set to `"unknown"` if the column is missing.

### `window_features(df)`

Return one row per window with:

- `t_start`, `t_end`, `src_ip`, `dst_ip`
- The nine features in `FEATURES`
- These additional columns, which are metadata and must not be used as model features:
  - `dominant_fc`: most frequent function code; break ties by choosing the smallest code.
  - `write_requests`: number of write requests, defined as rows where the function code is in `WRITE_FC` and `start_addr >= 0`. Responses echo the write function code and must not count.
  - `write_fc`: function code of the first write request, or `0` if there is none.
  - `write_ts`: timestamp of the first write request, or `NaN` if there is none. Because a window may span a long pause, `t_start` can be minutes earlier than `write_ts`.
  - `request_fraction`: share of request rows, where `start_addr >= 0`; use this to distinguish requesters from responders.
  - `label`: most frequent non-benign label in the window; break ties by choosing the smallest label. Use `"benign"` only when every record is benign.

Use these feature definitions:

- `req_rate = WINDOW / max(duration, 1 ms)`
- `iat_std`: population standard deviation of inter-arrival gaps
- `read_fraction` and `write_fraction`: fractions of function codes in `READ_FC` and `WRITE_FC`
- `unique_fc`: number of distinct function codes
- `addr_span`: maximum minus minimum `start_addr`
- `mean_quantity`, `latency_mean`, `exception_rate`: means of the corresponding columns

### `window_sequences(df)`

Return the same windows as `window_features`, with identical pairs, order, and count, so row `i` corresponds to row `i` of `window_features`.

Return:

1. A `float32`, unscaled NumPy array of shape `(n_windows, WINDOW, 8)`.
2. A metadata DataFrame with `t_start`, `t_end`, `src_ip`, `dst_ip`, `dominant_fc`, and `label`.

Use channels in `SEQ_FEATURES` order:

1. `is_read`
2. `is_write`
3. `is_response` (`start_addr < 0`)
4. `addr` (`0` for responses)
5. `qty`
6. `log_iat_ms`: `log1p` of the gap, in milliseconds, from the previous record of the same pair
7. `log_latency_ms`: `log1p(latency_ms)`
8. `exc`

Use log-scaled time values because they are heavy-tailed. Do not encode function codes as numeric values.

### `relabel_by_intervals(df, intervals)`

Overwrite labels using the attack-log time windows so that labeling is uniform across methods.

## Tests

Test that `window_features` exactly matches a straightforward reference implementation on a sample dataset. Also test that `window_sequences` has the same window alignment, order, and count.
