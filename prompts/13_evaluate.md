# 13 — `evaluate.py`

Create `evaluate.py` to evaluate three detection methods and the write rule using consistent labels and data splits.

## Data and evaluation setup

- For each method, train on a benign partition, calibrate thresholds on a separate benign partition, and measure false-positive rate (FPR) on a third benign partition. Use the time-based 70/15/15 split implemented by `_time_split`.
- Methods 1 and 2 use transaction CSVs and windows from `features.py`.
- Method 3 uses PCAPs and sessions.
- Select methods with `--methods`.
- Skip Method 3 if the required PCAPs or attack log are unavailable.

## Metrics and reports

Report results at both the 98th and 99.5th percentile operating points, with methods as columns. Include:

- Per-attack true-positive rate (TPR) by MITRE technique, with a separate row for each attack category. Keep `port-scan` and `ip-scan` separate even though both map to `T0846`. Include the number of windows in each row.
- Results under both labeling schemes:
  1. Attack-log time windows.
  2. Windows containing attack records, based on the CSV’s per-row labels.
- Show `-` when a category has no windows. Scans and failed replays produce no Modbus rows, so mark them unreachable for Methods 1–2 rather than reporting a detection rate.
- Benign FPR on the held-out benign slice, reported separately from benign periods in the attack capture.
- Precision, recall, and F1, plus macro-averaged recall (the mean of per-attack TPRs). Note that pooled F1 is weighted toward denial-of-service attacks.
- A comparison of methods at equal false-alarm rates.
- Results for Method 2 across multiple seeds.

Optionally evaluate performance at the alert level using `aggregator.py`, including alerts per hour, the share of alerts on benign traffic, and the number of attacks that receive at least one high- or critical-severity alert with the correct technique hint.