# 12 — `run_demo.py`

Create `run_demo.py` to run the end-to-end demo on transaction CSVs.

## Workflow

1. **Train on benign traffic.**
   - Split data by time exactly as `evaluate.py` does: first 70% for training, next 15% for calibration, using `_time_split`.
   - Train the Isolation Forest and, unless `--no-autoencoder` is specified, the CNN-BiLSTM autoencoder. Support `--ae-epochs` (default: 30).
   - Calibrate both models on the calibration slice.
   - Save the forest to `out/model.joblib`.
   - For each feature, compute the benign training-window median and 98th percentile for use in explanations.

2. **Score the demo capture.**
   - Optionally relabel data from `--attack-log` windows. Without this option, use the CSV’s existing per-row labels.
   - Run the write rule unless `--no-rule` is specified.
   - Accept `--allowed-writers` as a comma-separated list.
   - Default `--allowed-writers` to `192.168.0.21`, which applies only to synthetic data. For ICSSIM captures, use `"192.168.0.22,192.168.0.23"`; quote the value in PowerShell.

3. **Aggregate** detector events into alerts.

4. **Explain** alerts when `--explain` is enabled.
   - Use the local SLM only for high- and critical-severity alerts.
   - Pass the computed normal ranges to the explanation layer.
   - Print a progress counter. Note that a CPU-only model may take approximately 15 seconds per alert.

5. Write `out/alerts.jsonl` and print a severity table with these columns:

   `severity, src → dst, models, events, hint, truth`

## Command-line flags

Support:

`--train --demo --attack-log --allowed-writers --no-rule --no-autoencoder --ae-epochs --explain`

If required inputs are missing, print a clear message explaining what is missing and how to provide it.

Document the ICSSIM command line in the module docstring.
