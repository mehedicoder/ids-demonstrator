# 01 — `config.py`

Create `config.py` to hold shared configuration and utilities for the pipeline.

## Constants

- `WINDOW = 10` transactions and `STEP = 5` for statistical detectors.
- `READ_FC = {1, 2, 3, 4}` and `WRITE_FC = {5, 6, 15, 16}`.
- `FEATURES`, in this order: `req_rate`, `iat_std`, `read_fraction`, `write_fraction`, `unique_fc`, `addr_span`, `mean_quantity`, `latency_mean`, `exception_rate`.
- `PCT_POINTS = (98.0, 99.5)` for the two operating points.
- `PAD_SECONDS = 2.0`, the tail added to each attack window for responses still in flight.
- `ATTACK_TO_MITRE`:
  - `port-scan`, `ip-scan` → `T0846`
  - `ddos` → `T0814`
  - `mitm` → `T0830`
  - `replay` → `T0831`
  - `command-injection` → `T0855`
- `ATTACK_ORDER`: the report order of those six categories.

## Functions

- `load_intervals(attack_log, pad=PAD_SECONDS)`: Read an ICSSIM attacker-summary CSV with columns such as `attack`, `startStamp`, and `endStamp`. Strip whitespace from headers and values. Return a list of `(start, end + pad, technique)` tuples. Map known attack names through `ATTACK_TO_MITRE`; return unknown attack names unchanged.
- `label_for_ts(ts, intervals)`: Return the technique from the first interval containing `ts`, using inclusive bounds; otherwise return `"benign"`.
- `calibrate(raw, p50, p98, p995)`: Accept a scalar or array of raw anomaly scores and map scores piecewise-linearly to the shared 0–1 scale: `p50 → 0`, `p98 → 0.5`, and `p99.5 → 1.0`. Clip values below `p50` to `0` and above `p99.5` to `1.0`. Guard equal percentile values with a denominator floor of `1e-9`.

Document that scores saturate at `1.0`, so windows above `p99.5` cannot be ranked against each other. Explain that every detector uses `calibrate`, making a calibrated score of `0.5` mean “as unusual as the top 2% of benign windows” across detectors. This is a percentile scale, not a probability.