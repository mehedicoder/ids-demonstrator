# 12 - `run_demo.py`

Create `run_demo.py`, the end-to-end demo on transaction CSVs. Reuse the training, rule and
split functions of `evaluate.py`; do not duplicate them.

## Steps
1. **Train** on benign data (70/15/15 by time). Save the forest to `out/model.joblib`. Print
   held-out false alarms of both methods. Compute the normal range of each feature (2nd
   percentile, median, 98th percentile), overall and per connection.
2. **Score** the demo capture with Method 1, Method 2 and both rules. Print detection per
   technique and direction. Labels come from the CSV unless `--attack-log` is given.
3. **Aggregate** and drop incidents with fewer than `--min-windows` windows, but never one
   where a rule fired.
4. **Explain** high and critical alerts, using the connection's own normal range if it was
   seen in training. Report how many summaries were rejected, and why.
5. **Write** `out/alerts.jsonl` and print severity, src -> dst, models, windows, hint, truth.

## Options
| Option | Default |
|---|---|
| `--train`, `--demo` | `data/benign.csv`, `data/attack.csv` |
| `--threshold p98 / p995` | `p995` |
| `--min-windows` | 3 |
| `--allowed-writers a,b` | hosts that write in the benign data |
| `--ae-epochs`, `--ae-nets` | 30, 3 |
| `--no-autoencoder`, `--no-rule` | off |
| `--explain`, `--explain-template` | off (with Ollama, without a model) |
| `--bert`, `--bert-epochs` | off, 5 (experimental, not reliable) |

If an input file is missing, say which command creates it.
