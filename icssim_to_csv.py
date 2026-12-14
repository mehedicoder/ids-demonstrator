"""Adapter: ICSSIM traffic.pcap + attack-log CSV  ->  demonstrator CSV.

ICSSIM (Dehlaghi-Ghadim et al.) captures Modbus/TCP with tcpdump on br_icsnet,
and its attacker writes an attack-log whose rows are:
    attack,startStamp,endStamp,startTime,endTime,attackerMAC,attackerIP,description
startStamp/endStamp are Unix timestamps -> exact ground-truth windows.

This parses Modbus transactions from the PCAP, matches requests to responses
to get latency, and labels each transaction by the attack-log (time + attacker
IP, and for MITM/replay also the attacker MAC, since those keep the victims'
IPs), producing the schema features.py expects:
    ts, src_ip, dst_ip, src_mac, dst_mac, func_code, start_addr, quantity, latency_ms, exception, label

Usage:
    python icssim_to_csv.py traffic.pcap attacker_summary.csv --out-dir data --split-benign
"""
import argparse
import os
import struct

import pandas as pd
from scapy.all import IP, TCP, Ether, PcapReader   # PcapReader streams: low memory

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
    return {"txn": txn, "unit": unit, "func": func, "base_func": base_func,
            "is_exception": is_exception, "start_addr": start_addr, "quantity": quantity}


def extract_transactions(pcap_path, modbus_port=MODBUS_PORT):
    rows, pending = [], {}   # pending: (cli,srv,txn) -> request time, for latency
    with PcapReader(pcap_path) as pcap:          # stream one packet at a time
        for pkt in pcap:
            if IP not in pkt or TCP not in pkt:
                continue
            tcp, ip = pkt[TCP], pkt[IP]
            payload = bytes(tcp.payload)
            if not payload:
                continue
            is_req = tcp.dport == modbus_port
            is_resp = tcp.sport == modbus_port
            if not (is_req or is_resp):
                continue
            m = parse_modbus(payload, is_req)
            if m is None:
                continue
            ts = float(pkt.time)
            if is_req:
                key = (ip.src, ip.dst, m["txn"])
                pending[key] = ts
                latency_ms = None
            else:  # response: match to its request
                key = (ip.dst, ip.src, m["txn"])
                t0 = pending.pop(key, None)
                latency_ms = (ts - t0) * 1000 if t0 is not None else None
            eth = pkt.getlayer(Ether)
            rows.append({
                "ts": ts, "src_ip": ip.src, "dst_ip": ip.dst,
                "src_mac": eth.src.lower() if eth is not None else "",
                "dst_mac": eth.dst.lower() if eth is not None else "",
                "func_code": m["base_func"],
                "start_addr": m["start_addr"] if m["start_addr"] is not None else -1,
                "quantity": m["quantity"] if m["quantity"] is not None else 0,
                "latency_ms": latency_ms if latency_ms is not None else 0.0,
                "exception": int(m["is_exception"]),
            })
    return pd.DataFrame(rows)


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
            involves = (df.src_mac == atk_mac) | (df.dst_mac == atk_mac)
            mask = in_window & involves
        else:
            involves = (df.src_ip == atk_ip) | (df.dst_ip == atk_ip)
            mask = in_window & involves
        df.loc[mask, "label"] = mitre
    warn_unlabelled_attacker_traffic(df, log)
    return df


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
    ap.add_argument("attack_log")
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
    df = label(df, a.attack_log).sort_values("ts").reset_index(drop=True)

    full = os.path.join(a.out_dir, "icssim_all.csv")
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