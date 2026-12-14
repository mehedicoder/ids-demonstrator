# 03 — `icssim_to_csv.py`

Create `icssim_to_csv.py` to passively analyze an existing ICSSIM PCAP offline and convert it, together with its attacker-summary CSV, into a transaction CSV. Do not transmit traffic, interact with devices, or modify the capture.

## Parsing and request/response matching

Use Scapy’s `PcapReader` to stream packets. Parse Modbus/TCP ADUs (MBAP header and PDU). Match requests sent to destination port 502 with responses from source port 502 by connection and transaction ID, then calculate `latency_ms`.

Write these columns:

`ts, src_ip, dst_ip, src_mac, dst_mac, func_code, start_addr, quantity, latency_ms, exception, label`

Emit one row per request and one row per response:

- **Request row:** sender → PLC; extract `func_code`, `start_addr` (≥ 0), and `quantity` from the PDU; set `latency_ms = 0` and `exception = 0`.
- **Response row:** PLC → requester; use the same `func_code` without the exception bit; set `start_addr = -1` and `quantity = 0`; set `latency_ms` to the time since the matching request; set `exception = 1` if the function code has the `0x80` bit set.

`features.py` uses `start_addr >= 0` to distinguish requests from responses, including for write-request counting and alert direction. Reserve `-1` for response rows.

## Labeling

Label transactions using the attack-summary time windows and attacker identity:

- Match attacker IP for scans, DDoS, and command-injection categories.
- Match attacker MAC for MITM and replay categories, where victim IPs may be retained.
- Apply a configurable grace period after each window end for packets still in flight. Default to `PAD_SECONDS` from `config.py`.
- Use the attack-category-to-MITRE mappings from `config.py`.

Warn if traffic matching an attacker identity falls outside the available log windows and would otherwise be labeled `"benign"`; do not silently treat missing log coverage as confirmed benign traffic. Also report how many rows were labeled within each attack window, so windows that produced no Modbus rows (such as scans or failed replays) are visible.

## Command-line options and error handling

- Support `--out-dir` to set the output location.
- Support `--split-benign` to also write a benign-only CSV.
- Handle malformed, truncated, or unmatched packets gracefully. Count and report these cases. An unmatched request must not produce a response row.
- Document how malformed, truncated, unmatched, and otherwise unparseable packets are handled.