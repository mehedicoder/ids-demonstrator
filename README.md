# ModbusTrace — IDS Demonstrator

Layered one-class anomaly detection for Modbus/TCP. Three detectors, all trained on
benign traffic only, compared on the same data and labels, then combined into alerts
and (optionally) explained by a local small language model.

```
PCAP / CSV ─┬─ features.py  (statistical windows) ─┬─ Isolation Forest ─┐
            │                                       └─ CNN-BiLSTM AE   ─┤
                                                                         ▼
                                              aggregator.py (incidents + MITRE ATT&CK)
                                                                         ▼
                                              explain.py (local SLM) ─ out/alerts.jsonl
```

## Methods

| # | Detector | Input | Signal | File |
|---|----------|-------|--------|------|
| 1 | Isolation Forest | 9 per-window statistics | outlier score | `detectors.py` |
| 2 (in progress) | CNN-BiLSTM autoencoder | per-transaction sequence | reconstruction error | `autoencoder.py` |

All three are one-class (benign-only). Methods 1 and 2 work on transaction windows;
Scores are calibrated so the 98th-percentile benign score
maps to 0.5 and the 99.5th to 1.0.

## Install

```bash
pip install -r requirements.txt    # torch is only needed for Methods 2 and 3
```

## Quickstart (end to end)

**A. You already have the transaction CSVs** (e.g. from an earlier ICSSIM conversion).
Drop five files into `data/` and run — no conversion needed. From the project folder
(PowerShell; use `cp` on macOS/Linux):

```powershell
Copy-Item <path>\benign_train.csv  data\benign.csv       # benign transactions
Copy-Item <path>\icssim_all.csv    data\attack.csv        # mixed transactions (labelled)
Copy-Item <path>\attack_log.csv    data\attack_log.csv    # ICSSIM attacker summary
Copy-Item <path>\benign.pcap       data\pcap\benign.pcap  # Method 3 training capture
Copy-Item <path>\mixed.pcap        data\pcap\attack.pcap  # Method 3 test capture
```

**B. You only have the PCAPs.** Convert them first (see [`data/README.md`](data/README.md)),
then you have the same five files.

**Run it:**

```powershell
# 1) quick check - CSV methods only (fast)
python evaluate.py --methods iforest,autoencoder --ae-epochs 10

# optional end-to-end alert demo -> out/alerts.jsonl
python run_demo.py --train data/benign.csv --demo data/attack.csv \
                   --attack-log data/attack_log.csv --allowed-writers 192.168.0.21
```

## Data

See [`data/README.md`](data/README.md). In short, provide:

```
data/benign.csv  data/attack.csv  data/attack_log.csv
data/pcap/benign.pcap  data/pcap/attack.pcap
```

## Run

**End-to-end demo** (train → detect → aggregate → alerts):

```bash
python run_demo.py --train data/benign.csv --demo data/attack.csv \
                   --attack-log data/attack_log.csv --allowed-writers 192.168.0.21
python run_demo.py --explain          # + local Ollama explanations
python run_demo.py --no-autoencoder   # Isolation Forest + rule only (no torch)
```

**Evaluation** (per-attack TPR, benign FPR, Precision/Recall/F1 at the 98th and 99.5th
percentiles, all three methods side by side):

```bash
python evaluate.py \
    --benign-csv data/benign.csv --attack-csv data/attack.csv \
    --benign-pcap data/pcap/benign.pcap --attack-pcap data/pcap/attack.pcap \
    --attack-log data/attack_log.csv
# subset: --methods iforest,autoencoder
```

## Evaluation protocol

- Operating points: **98th and 99.5th percentile** of benign anomaly scores.
- **Per-attack TPR** at both points, per MITRE ATT&CK for ICS technique.
- **FPR** on a benign partition disjoint from training and calibration.
- **Precision / Recall / F1**, reported with the DoS class imbalance stated.
- Scans (T0846) have no Modbus payload, so they are visible to Methods 1/2 (traffic
  shape) but not to Method 3 (no protocol tokens); unreachable techniques show `-`.

## Files

```
config.py          constants, MITRE map, score calibration
features.py        transactions -> statistical windows / per-transaction sequences
detectors.py       Method 1 (Isolation Forest) + write-allowlist rule
autoencoder.py     Method 2 (CNN-BiLSTM reconstruction autoencoder)
aggregator.py      events -> incidents, severity, MITRE hint
explain.py         local SLM explanations (Ollama) with a template fallback
evaluate.py        unified detection evaluation
run_demo.py        end-to-end detect -> aggregate -> explain
generate_data.py   synthetic Modbus traffic (stand-in for real captures)
icssim_to_csv.py   ICSSIM PCAP + attack log -> transaction CSV
prompts/           the prompt used to generate each script, in build order
```

## Adding another detector

Emit events in the `detectors.py` schema (`model_id`, `detect(...) -> [events]`, each
with a 0–1 `score`, `is_anomaly`, and a `context`) and add it to `run_demo.py`'s detector
list. The aggregator needs no changes.
