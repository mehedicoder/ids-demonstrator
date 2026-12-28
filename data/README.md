# Data

```
data/pcap/benign.pcap   benign capture
data/pcap/attack.pcap   capture with attacks
data/attack_log.csv     ICSSIM attacker summary: when each attack ran (ground truth)
data/benign.csv         converted from benign.pcap; trains Methods 1 and 2
data/attack.csv         converted from attack.pcap, labelled with the log; test set
```

```bash
python icssim_to_csv.py data/pcap/benign.pcap --out data/benign.csv
python icssim_to_csv.py data/pcap/attack.pcap data/attack_log.csv --out data/attack.csv
```

Columns, one row per transaction (request + response):
`ts, src_ip, dst_ip, src_mac, dst_mac, func_code, start_addr, quantity, latency_ms, exception,
answered, copies, label`

Attack-log columns:
`attack, startStamp, endStamp, startTime, endTime, attackerMAC, attackerIP, description`.
Labels need the log that belongs to the capture; `evaluate.py` warns if the times do not match.
