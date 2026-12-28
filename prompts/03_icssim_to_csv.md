# 03 - `icssim_to_csv.py`

Create `icssim_to_csv.py` to convert an ICSSIM PCAP plus its attack log into a transaction
CSV. Offline only.

    python icssim_to_csv.py data/pcap/benign.pcap --out data/benign.csv
    python icssim_to_csv.py data/pcap/attack.pcap data/attack_log.csv --out data/attack.csv

## Parsing
- Stream raw frames with Scapy's `RawPcapReader` (pcap and pcapng) and unpack headers with
  `struct`; Scapy fully parsing each packet is too slow for millions of packets.
- Split a TCP payload into its ADUs. Skip anything that is not valid Modbus.
- For FC 5 and 6 the second field is the written value, so set `quantity = 1`.

## One row per transaction
Match on client, server, client port and transaction ID, within `TIMEOUT_S = 5`:
- `ts`: first time the request was seen
- `latency_ms`: from there to the last copy of the response (0 if none)
- `answered`: 1 or 0; `exception`: 1 if the response has the 0x80 bit
- `copies`: how often the same request was on the wire. A man in the middle relays packets,
  so his traffic shows 2 or more. A repeated request must not create a second row.
- also `src_mac, dst_mac, func_code, start_addr, quantity, label`

## Labels
- Log window plus `GRACE_S = 10` s, and the attacker must be involved: by IP for scans, DDoS
  and command injection; by MAC(any copy) for MITM and replay, which keep the victims' IPs.
- Without an attack log, label everything `benign`.
- Warn when attacker traffic ends up labeled benign. Print the row count per label.

Other options: `--out-dir`, `--split-benign`.
