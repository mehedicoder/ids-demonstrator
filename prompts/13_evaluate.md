# 13 - `evaluate.py`

Create `evaluate.py` to evaluate Method 1, Method 2, the rules and the final alerts. It also
holds the functions shared with `run_demo.py`: `time_split, train_iforest, train_autoencoder,
rule_events, normal_rate, keep`.

## Setup
- Split benign data by time: 70% trains, 15% calibrates, 15% measures false alarms. Train and
  calibrate with `TRAIN_STEP`, score with `STEP`.
- Split benign windows of the attack capture using the attack log: `clean` (outside every
  attack) and `collateral` (normal hosts during an attack, often really disturbed).
- Warn about log rows outside the capture.

## Window report, at p98 and p99.5, one column per method
- Detection per technique, also per sender, with the number of windows
- False alarms: held-out benign, clean part, and collateral on its own line
- Precision, recall, F1 (without collateral windows) and macro recall. Note that the first
  three are dominated by DoS windows.
- With both methods: "either" and "both" combinations
- List attack-log rows without any Modbus transaction. Scans and failed replays are invisible
  to every method here; do not count them as misses or as detections.

## Alert report
Alerts per severity, false alarms per hour, and for each attack-log row the number of
high/critical alerts and their technique hints.

## Options
`--benign-csv, --attack-csv, --attack-log, --methods iforest,autoencoder, --ae-epochs`, and
`--ae-seeds 0,10,20` for one Method 2 column per seed.

State that a capture used during development gives optimistic results.
