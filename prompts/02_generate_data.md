# 02 — `generate_data.py`

Create `generate_data.py` to generate deterministic, **tabular synthetic Modbus/TCP transaction logs** for testing the analysis pipeline until real captures are available. Do not create or transmit network traffic, interact with PLCs, or generate PCAP files.

Write:
- `data/benign.csv` with benign transactions only (default 12,000 rows, `--benign`).
- `data/attack.csv` with benign transactions plus clearly labelled, synthetic anomaly bursts, each separated by benign periods.

Use the project's transaction schema (`ts, src_ip, dst_ip, func_code, start_addr, quantity, latency_ms, exception, label`). Model one HMI (`192.168.0.21`) polling two simulated PLCs (`192.168.0.11`, `192.168.0.12`) approximately every 500 ms, mostly with reads (FC3/FC4) and occasional single-register writes (FC6). Represent attack periods only as abstract, labelled rows from a separate host (`192.168.0.42`); do not include executable commands or operational instructions. Use these MITRE technique IDs as labels: T0846, T0814, T0855, T0831.

Accept `--seed` (default 0) and `--out-dir` (default `data`) so output is reproducible.

Document clearly, in the module docstring and in the printed output, how this synthetic data differs from real ICSSIM captures, so defaults tuned on one are not silently used on the other:
- The data is synthetic and contains no PCAP; Method 3 requires real captures.
- It has one row per transaction, with latency on the request row. Real captures produce a request row and a separate response row (see `03_icssim_to_csv.md`).
- The only legitimate writer is `192.168.0.21` (FC6). In the ICSSIM captures, the writers are `192.168.0.22` and `192.168.0.23` (FC16), so `--allowed-writers` must be set accordingly in `run_demo.py`.
