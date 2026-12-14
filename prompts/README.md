# Prompts

These are the prompts used to generate the ModbusTrace demonstrator. One per Python
script. In build order from data preprocessing to evaluation. Each file is a
self-contained spec: given the shared conventions below and the prompt. An assistant
should reproduce the corresponding script.

## Shared conventions (assume in every prompt)
- Language: Python 3, standard scientific stack (numpy, pandas, scikit-learn, scapy,
  torch).
- Transaction CSV schema: `ts, src_ip, dst_ip, func_code, start_addr, quantity,
  latency_ms, exception, [label]`.
- Modbus: reads = FC 1-4, writes = FC 5,6,15,16; server port 502.
- One-class only: every detector trains on benign traffic.
- Operating points: 98th and 99.5th percentile of benign anomaly scores.
- MITRE ATT&CK for ICS: port/ip scan=T0846, ddos=T0814, mitm=T0830, replay=T0831,
  command-injection=T0855.
- Shared constants, the MITRE map and score calibration live in `config.py`.

## Order
01 config · 02 generate_data · 03 icssim_to_csv · 04 icsnad_to_csv (optional) · 05 features ·
06 tokenizer (todo) · 07 detectors · 08 autoencoder · 09 transformer (todo) · 10 aggregator ·
11 explain · 12 run_demo · 13 evaluate · 14 evaluate_slm (todo)
