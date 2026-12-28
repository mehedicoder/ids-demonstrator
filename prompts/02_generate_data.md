# 02 - `generate_data.py`

Create `generate_data.py` to write synthetic Modbus/TCP transaction logs for testing the
pipeline without captures. Tables only: no network traffic, no PLC access, no PCAP files.

## Output (default folder `data/synthetic`, so real CSVs in `data/` are never overwritten)
- `benign.csv`: benign rows only (default 12,000, `--benign`)
- `attack.csv`: benign rows with labelled anomaly bursts, separated by benign periods

Columns: `ts, src_ip, dst_ip, func_code, start_addr, quantity, latency_ms, exception, label`.
Options: `--out-dir`, `--benign`, `--seed` (default 0). Same seed, same files.

## Benign traffic
HMI `192.168.0.21` polls PLCs `192.168.0.11` and `.12` about every 500 ms: FC3 and FC4 reads,
about 5% FC6 writes, latency around 4 ms.

## Cluster of Anomaly (host `192.168.0.42`)
| Label | Rows |
|---|---|
| T0846 | 100 reads steping through register addresses, errors above 200 |
| T0814 | 300 reads a few ms apart, quantity 125, latency around 25 ms |
| T0855 | 20 FC16 rows, seconds apart |
| T0831 | 30 normal-looking reads, faster than the HMI |

## Notes
- Print the `run_demo.py` command that uses the generated files.
- This data is much easier than real traffic. Do not tune on it or quote results from it.
- The writer here is `.21` (FC6); in the ICSSIM captures it is `.22` and `.23` (FC16).
