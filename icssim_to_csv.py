"""Adapter: ICSSIM traffic.pcap + attack-log CSV  ->  demonstrator CSV.

ICSSIM (Dehlaghi-Ghadim et al.) captures Modbus/TCP with tcpdump on br_icsnet,
and its attacker writes an attack-log whose rows are:
    attack,startStamp,endStamp,startTime,endTime,attackerMAC,attackerIP,description
startStamp/endStamp are Unix timestamps -> exact ground-truth windows.

This parses Modbus transactions from the PCAP, matches requests to responses
to get latency, and labels each transaction by the attack-log (time + attacker
IP, and for MITM/replay also the attacker MAC, since those keep the victims'
IPs), producing the schema features.py expects:
    ts, src_ip, dst_ip, src_mac, dst_mac, func_code, start_addr, quantity,
    latency_ms, exception, answered, copies, label

Usage:
    python icssim_to_csv.py data/pcap/benign.pcap --out data/benign.csv
    python icssim_to_csv.py data/pcap/attack.pcap data/attack_log.csv --out data/attack.csv
"""
import argparse
import os
import struct

import pandas as pd
from scapy.utils import RawPcapReader   # raw frames only: ~50x faster than full dissection

MODBUS_PORT = 502

# ICSSIM attack category -> MITRE ATT&CK for ICS technique (matches demonstrator labels)
ATTACK_TO_MITRE = {
    "port-scan": "T0846",          # Remote System Discovery
    "ip-scan": "T0846",            # Remote System Discovery (ARP sweep)
    "ddos": "T0814",               # Denial of Service
    "mitm": "T0830",               # Adversary-in-the-Middle
    "replay": "T0831",             # Manipulation of Control (replay)
    "command-injection": "T0855",  # Unauthorized Command Message
}

# Attacks whose packets keep the victims' IPs (attacker only forwards/injects at L2),
# so they must be matched by the attacker MAC, not IP.
MAC_MATCHED = {"mitm", "replay"}
# Seconds after a logged endStamp that still count as attack: flood packets are
# still in flight when the attack script stops (seen: DDoS tail up to ~9 s).
GRACE_S = 10


# A request still unanswered after this long is reported as unanswered; a response copy
# (retransmission or relay) arriving later than this belongs to something else.
TIMEOUT_S = 5.0


def parse_modbus(payload, is_req):
    """Parse one Modbus/TCP ADU. Returns dict or None.
    MBAP: transaction(2) protocol(2) length(2) unit(1) | PDU: func(1) data..
    start_addr/quantity are only meaningful in REQUESTS; a response to FC 1-4
    carries byte_count + register data, not an address/quantity pair."""
    if len(payload) < 8:
        return None
    txn, proto, length, unit = struct.unpack(">HHHB", payload[:7])
    if proto != 0:
        return None
    func = payload[7]
    is_exception = bool(func & 0x80)
    start_addr = quantity = None
    data = payload[8:]
    base_func = func & 0x7F
    if is_req and not is_exception and len(data) >= 4 and base_func in (1, 2, 3, 4, 5, 6, 15, 16):
        start_addr, quantity = struct.unpack(">HH", data[:4])
        if base_func in (5, 6):      # single writes carry the VALUE here, not a quantity
            quantity = 1
    return {"txn": txn, "unit": unit, "func": func, "base_func": base_func,
            "is_exception": is_exception, "start_addr": start_addr, "quantity": quantity}


def _adus(payload):
    """Split a TCP payload into Modbus ADUs (several requests may share one segment)."""
    pos = 0
    while len(payload) - pos >= 8:
        size = 6 + struct.unpack(">H", payload[pos + 4:pos + 6])[0]
        if size < 8:
            return
        yield payload[pos:pos + size]
        pos += size


def _packets(pcap_path):
    """Yield (ts, raw ethernet frame). Reads pcap and pcapng, one packet at a time."""
    with RawPcapReader(pcap_path) as pcap:
        nano = getattr(pcap, "nano", False)
        for raw, m in pcap:
            if hasattr(m, "sec"):
                yield m.sec + m.usec * (1e-9 if nano else 1e-6), raw
            else:                                     # pcapng
                yield ((m.tshigh << 32) | m.tslow) / m.tsresol, raw


def extract_transactions(pcap_path, modbus_port=MODBUS_PORT):
    """One row per Modbus TRANSACTION (request + its response), client -> server.

    ts          first time the request was seen
    latency_ms  request to last copy of its response, i.e. what the client waited (0 if none)
    answered    0 if no response was seen within TIMEOUT_S
    copies      how often the request was on the wire: 1 normally, 2+ when it was
                retransmitted or relayed by a man in the middle"""
    rows, open_tx = [], {}          # (client, server, client port, txn) -> row
    for ts, raw in _packets(pcap_path):
        if len(raw) < 54 or raw[12:14] != b"\x08\x00" or raw[23] != 6:
            continue                                  # not IPv4/TCP over Ethernet
        tcp = 14 + (raw[14] & 15) * 4
        sport, dport = struct.unpack(">HH", raw[tcp:tcp + 4])
        is_req = dport == modbus_port
        if not is_req and sport != modbus_port:
            continue
        end = 14 + struct.unpack(">H", raw[16:18])[0]   # drops Ethernet padding
        payload = raw[tcp + (raw[tcp + 12] >> 4) * 4:end]
        src, dst = (".".join(map(str, raw[i:i + 4])) for i in (26, 30))
        smac, dmac = raw[6:12].hex(":"), raw[0:6].hex(":")
        for adu in _adus(payload):
            m = parse_modbus(adu, is_req)
            if m is None:
                continue
            key = (src, dst, sport, m["txn"]) if is_req else (dst, src, dport, m["txn"])
            row = open_tx.get(key)
            if row is not None and ts - row["ts"] > TIMEOUT_S:
                row = None
            if is_req:
                if row is not None and row["_adu"] == adu and (
                        not row["answered"] or row["_req_seq"] == raw[tcp + 4:tcp + 8]):
                    row["copies"] += 1
                    row["_macs"] |= {smac, dmac}
                    continue
                row = {"ts": ts, "src_ip": src, "dst_ip": dst, "src_mac": smac, "dst_mac": dmac,
                       "func_code": m["base_func"],
                       "start_addr": m["start_addr"] if m["start_addr"] is not None else 0,
                       "quantity": m["quantity"] if m["quantity"] is not None else 0,
                       "latency_ms": 0.0, "exception": 0, "answered": 0, "copies": 1,
                       "_adu": adu, "_req_seq": raw[tcp + 4:tcp + 8], "_macs": {smac, dmac}}
                open_tx[key] = row
                rows.append(row)
            elif row is not None:
                row["latency_ms"] = (ts - row["ts"]) * 1000
                row["answered"] = 1
                row["exception"] = int(m["is_exception"])
                row["_macs"] |= {smac, dmac}
    df = pd.DataFrame(rows)
    return df.drop(columns=["_adu", "_req_seq"]) if len(df) else df


def label(df, attack_log):
    log = pd.read_csv(attack_log, skipinitialspace=True)
    log.columns = [c.strip() for c in log.columns]
    df["label"] = "benign"
    for _, a in log.iterrows():
        cat = str(a["attack"]).strip()
        mitre = ATTACK_TO_MITRE.get(cat, cat)
        atk_ip = str(a.get("attackerIP", "")).strip()
        atk_mac = str(a.get("attackerMAC", "")).strip().lower()
        in_window = (df.ts >= float(a["startStamp"])) & (df.ts <= float(a["endStamp"]) + GRACE_S)

        # DDoS is now matched by attacker IP like the others: window-only labelling
        # also marked normal HMI<->PLC traffic inside the window as attack.
        if cat in MAC_MATCHED and atk_mac:
            involves = df._macs.map(lambda m: atk_mac in m)
            mask = in_window & involves
        else:
            involves = (df.src_ip == atk_ip) | (df.dst_ip == atk_ip)
            mask = in_window & involves
        df.loc[mask, "label"] = mitre
    warn_unlabelled_attacker_traffic(df, log)
    return df.drop(columns="_macs")


def warn_unlabelled_attacker_traffic(df, log):
    """Attacker IP/MAC traffic labelled benign usually means a missing log row
    (e.g. the command injection before the logging fix) or a too-short window."""
    ips = {str(x).strip() for x in log.get("attackerIP", []) if str(x).strip()}
    macs = {str(x).strip().lower() for x in log.get("attackerMAC", []) if str(x).strip()}
    if not ips and not macs:
        return
    sus = (df.label == "benign") & (df.src_ip.isin(ips) | df.dst_ip.isin(ips)
                                    | df.src_mac.isin(macs) | df.dst_mac.isin(macs))
    if sus.any():
        s = df[sus]
        print(f"WARNING: {sus.sum()} attacker packets are labelled benign "
              f"({s.ts.min():.3f} -> {s.ts.max():.3f}); function codes "
              f"{sorted(s.func_code.unique().tolist())}. Check the attack log.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("attack_log", nargs="?", help="leave out for a benign capture: everything is labelled benign")
    ap.add_argument("--out", help="write one CSV with this name instead of the files in --out-dir")
    ap.add_argument("--out-dir", default="data")
    ap.add_argument("--split-benign", action="store_true",
                    help="also write benign_train.csv (benign only) + demo_mixed.csv (all)")
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)

    print(f"Parsing {a.pcap} ...")
    df = extract_transactions(a.pcap)
    if df.empty:
        print("No Modbus transactions found. Check the capture interface/port.")
        return
    if a.attack_log:
        df = label(df, a.attack_log)
    else:
        df = df.drop(columns="_macs").assign(label="benign")
    df = df.sort_values("ts").reset_index(drop=True)

    full = a.out or os.path.join(a.out_dir, "icssim_all.csv")
    df.to_csv(full, index=False)
    counts = df.label.value_counts().to_dict()
    print(f"{len(df)} transactions -> {full}")
    print("label counts:", counts)

    if a.split_benign:
        benign = df[df.label == "benign"]
        benign.to_csv(os.path.join(a.out_dir, "benign_train.csv"), index=False)
        df.to_csv(os.path.join(a.out_dir, "demo_mixed.csv"), index=False)
        print(f"benign_train.csv: {len(benign)} rows | demo_mixed.csv: {len(df)} rows")


if __name__ == "__main__":
    main()