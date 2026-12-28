# Prompts

One prompt per Python script, in build order. With the conventions below, each is a complete
spec for its script.

## Shared conventions (assume in every prompt)
- Python 3 with numpy, pandas, scikit-learn, scapy, torch.
- Transaction CSV, ONE row per transaction (request + response), client -> server:
  `ts, src_ip, dst_ip, func_code, start_addr, quantity, latency_ms, exception,
  [answered], [copies], [label]`
- Modbus: reads = FC 1-4, writes = FC 5, 6, 15, 16; server port 502.
- One-class: detectors train on benign traffic only. The attack capture is only scored.
- Operating points: 98th and 99.5th percentile of benign anomaly scores.
- MITRE ATT&CK for ICS: port-scan, ip-scan = T0846, ddos = T0814, mitm = T0830,
  replay = T0831, command-injection = T0855.
- Constants, MITRE map and thresholds live in `config.py`.

## Order
01 config, 02 generate_data, 03 icssim_to_csv, 05 features, 07 detectors, 08 autoencoder,
10 aggregator, 11 explain, 12 run_demo, 13 evaluate
