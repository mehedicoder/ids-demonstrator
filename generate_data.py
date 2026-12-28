"""Synthetic Modbus/TCP transaction logs, as a stand-in until real captures are provided.

Writes data/synthetic/benign.csv (benign only) and data/synthetic/attack.csv (benign + labelled attacks).
Labels use the same MITRE ATT&CK for ICS techniques as the ICSSIM pipeline, so the demo
and evaluation run unchanged on real data. Columns:
    ts, src_ip, dst_ip, func_code, start_addr, quantity, latency_ms, exception, label
"""
import argparse
import os

import numpy as np
import pandas as pd

HMI = "192.168.0.21"
PLCS = ["192.168.0.11", "192.168.0.12"]
ATTACKER = "192.168.0.42"


def benign(n, t0, rng):
    rows, t = [], t0
    for _ in range(n):
        t += rng.normal(0.5, 0.03)
        fc = int(rng.choice([3, 4, 6], p=[0.6, 0.35, 0.05]))
        rows.append(dict(ts=t, src_ip=HMI, dst_ip=rng.choice(PLCS), func_code=fc,
                         start_addr=int(rng.choice([0, 10, 20, 100])),
                         quantity=1 if fc == 6 else int(rng.choice([1, 2, 10])),
                         latency_ms=max(0.5, rng.normal(4.0, 0.8)), exception=0, label="benign"))
    return rows, t


def attack(mitre, t, rng):
    rows, plc = [], rng.choice(PLCS)
    if mitre == "T0846":        # reconnaissance: sequential register scan
        for addr in range(0, 400, 4):
            t += rng.uniform(0.01, 0.03)
            rows.append(dict(ts=t, src_ip=ATTACKER, dst_ip=plc, func_code=3, start_addr=addr,
                             quantity=4, latency_ms=rng.normal(4, 0.8),
                             exception=int(addr > 200), label=mitre))
    elif mitre == "T0814":      # denial of service: request flood
        for _ in range(300):
            t += rng.uniform(0.001, 0.004)
            rows.append(dict(ts=t, src_ip=ATTACKER, dst_ip=plc, func_code=3, start_addr=0,
                             quantity=125, latency_ms=rng.normal(25, 6), exception=0, label=mitre))
    elif mitre == "T0855":      # unauthorized command: writes to status registers
        for _ in range(20):
            t += rng.uniform(2, 6)
            rows.append(dict(ts=t, src_ip=ATTACKER, dst_ip=plc, func_code=16,
                             start_addr=int(rng.choice([0, 10, 16])), quantity=2,
                             latency_ms=rng.normal(6, 1), exception=0, label=mitre))
    elif mitre == "T0831":      # replay: re-sent benign-looking reads, bursty
        for _ in range(30):
            t += rng.uniform(0.3, 0.5)
            rows.append(dict(ts=t, src_ip=ATTACKER, dst_ip=plc, func_code=3,
                             start_addr=int(rng.choice([0, 10, 20])), quantity=2,
                             latency_ms=rng.normal(4, 0.8), exception=0, label=mitre))
    return rows, t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", default="data/synthetic")
    ap.add_argument("--benign", type=int, default=12000)
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    rng = np.random.default_rng(a.seed)

    train_rows, t = benign(a.benign, 1_700_000_000.0, rng)
    pd.DataFrame(train_rows).to_csv(os.path.join(a.out_dir, "benign.csv"), index=False)

    rows, t = benign(3000, t + 60, rng)
    for mitre in ["T0846", "T0814", "T0855", "T0831"]:
        more, t = benign(800, t + 30, rng); rows += more
        atk, t = attack(mitre, t + 5, rng); rows += atk
    tail, _ = benign(800, t + 30, rng); rows += tail
    pd.DataFrame(rows).to_csv(os.path.join(a.out_dir, "attack.csv"), index=False)

    print(f"wrote {a.out_dir}/benign.csv ({len(train_rows)} rows) and "
          f"{a.out_dir}/attack.csv ({len(rows)} rows)")
    print(f"run: python run_demo.py --train {a.out_dir}/benign.csv --demo {a.out_dir}/attack.csv")


if __name__ == "__main__":
    main()
