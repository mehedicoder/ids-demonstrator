# Where to put your data

This folder is where you drop the captures.

## Expected files

```
data/
  benign.csv        benign transactions        (trains Methods 1 & 2; split into train/calib/test inside)
  attack.csv        mixed transactions          (test set for Methods 1 & 2)
  attack_log.csv    ICSSIM attacker_summary.csv (ground-truth attack windows)
  pcap/
    benign.pcap     benign capture              (Method 3 trains on this)
    attack.pcap     mixed capture               (Method 3 test set)
```

## From an ICSSIM capture

If you have the PCAPs and the attacker summary, build the CSVs with the converter:

```bash
python icssim_to_csv.py pcap/benign.pcap empty_log.csv  --out-dir . --split-benign   # -> benign_train.csv
python icssim_to_csv.py pcap/attack.pcap attack_log.csv --out-dir attack_out           # -> attack_out/icssim_all.csv
```

Then place/rename so the names match the list above:

| Your capture file                  | Put it here          |
|------------------------------------|----------------------|
| `benign_2h.pcap`                   | `data/pcap/benign.pcap` |
| `mixed.pcap`                       | `data/pcap/attack.pcap` |
| `attacker_summary.csv`             | `data/attack_log.csv`   |
| `benign_train.csv` (converted)     | `data/benign.csv`       |
| `icssim_all.csv` (converted)       | `data/attack.csv`       |

`empty_log.csv` is just the header row:

```
attack,startStamp,endStamp,startTime,endTime,attackerMAC,attackerIP,description
```

## No capture yet?

`python generate_data.py` writes synthetic `benign.csv` and `attack.csv` so the
CSV-based parts (Isolation forest) run immediately. 