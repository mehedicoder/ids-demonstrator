"""Regression tests for faults that once hid attacks or invented alarms.   python -m pytest tests"""
import os
import struct
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aggregator import Aggregator, typical_event                                            # noqa: E402
from detectors import ModbusConnectionRule, ModbusIsolationForest, ModbusWriteRule  # noqa: E402
from explain import check_summary, template                                  # noqa: E402
from features import window_features, window_sequences                       # noqa: E402
from icssim_to_csv import extract_transactions                               # noqa: E402

HMI, PLC, BAD = "192.168.0.21", "192.168.0.11", "192.168.0.42"


def poll(n, cycle=5, t0=0.0, src=HMI, latency=0.2, start=0, seed=0):
    """An HMI that reads `cycle` registers in turn, twice a second."""
    rng = np.random.default_rng(seed)
    i = np.arange(start, start + n)
    return pd.DataFrame({
        "ts": t0 + (i // cycle) * 0.5 + (i % cycle) * 0.001 + rng.uniform(0, 1e-4, n),
        "src_ip": src, "dst_ip": PLC, "func_code": 3, "start_addr": (i % cycle) * 2, "quantity": 2,
        "latency_ms": latency * rng.uniform(0.8, 1.2, n), "exception": 0, "answered": 1, "copies": 1,
        "label": "benign"})


def window_event(ts, **features):
    f = {"req_rate": 1.0, "mean_copies": 1.0, "exception_rate": 0.0, **features}
    return {"ts": ts, "model_id": "m", "src_ip": HMI, "dst_ip": PLC, "protocol": "modbus", "score": 1.0,
            "is_anomaly": True, "context": {"dominant_function_code": 3, "features": f, "ground_truth": "benign"}}


def test_every_incident_becomes_an_alert():
    agg = Aggregator(gap_seconds=10)
    agg.ingest([window_event(t) for t in (0, 1, 100, 101, 102, 500)])
    assert [a["n_events"] for a in agg.alerts()] == [2, 3, 1]


def test_flood_and_relay_hints():
    for f, hint in (({"req_rate": 900.0}, "T0814"), ({"mean_copies": 2.0}, "T0830"), ({}, "Unclassified")):
        agg = Aggregator(normal_rate=20)
        agg.ingest([window_event(t, **f) for t in range(5)])
        assert agg.alerts()[0]["mitre_hint"].startswith(hint)


def test_evidence_comes_from_a_typical_window():
    agg = Aggregator(normal_rate=20)
    agg.ingest([window_event(t, mean_copies=c, req_rate=r) for t, c, r in
                ((0, 1.1, 550.0), (1, 2.0, 2.0), (2, 2.0, 2.1), (3, 2.1, 1.9), (4, 1.0, 0.1))])
    lead = typical_event(agg.events)["context"]["features"]
    assert lead["mean_copies"] == 2.0 and lead["req_rate"] < 3


def test_rules_see_hosts_with_fewer_messages_than_a_window():
    benign, one = poll(100), poll(1, src=BAD, t0=5)
    one["func_code"] = 16
    assert len(window_features(one)) == 0
    assert len(ModbusWriteRule([HMI]).detect(one)) == 1
    assert len(ModbusConnectionRule().fit(benign).detect(one)) == 1
    assert ModbusConnectionRule().fit(benign).detect(benign) == []


def test_scan_and_replay_are_told_apart():
    rule = ModbusConnectionRule().fit(poll(100))
    scan = poll(100, cycle=100, src=BAD)
    for df, hint in ((scan, "T0846"), (poll(100, src=BAD), "T0831")):
        agg = Aggregator(normal_rate=20)
        agg.ingest(rule.detect(df))
        assert agg.alerts()[0]["mitre_hint"].startswith(hint)


def test_forest_scores_beyond_the_training_range():
    model = ModbusIsolationForest().fit(window_features(poll(3000), 1), window_features(poll(1000, t0=1e4), 1))
    late, later = (model.raw_scores(window_features(poll(50, latency=x))).mean() for x in (30, 3000))
    assert later > late > model.thresholds.pooled[1]


def test_poll_phase_does_not_raise_alarms():
    """A capture that starts elsewhere in the poll cycle is still normal traffic."""
    model = ModbusIsolationForest().fit(window_features(poll(3000), 1), window_features(poll(1000, t0=1e4), 1))
    for start in range(5):
        assert (model.scores(window_features(poll(1000, start=start, seed=9))) >= 1).mean() < 0.05


def test_both_window_functions_agree():
    df = pd.concat([poll(203), poll(57, src=BAD)])
    w, (meta, X) = window_features(df), window_sequences(df)
    assert len(w) == len(meta) == len(X)
    assert (w.t_start == meta.t_start).all() and (w.src_ip == meta.src_ip).all()


def _frame(src, dst, sport, dport, txn, pdu, smac=b"\1" * 6, seq=1):
    adu = struct.pack(">HHHB", txn, 0, len(pdu) + 1, 1) + pdu
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, 0x18, 1000, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40 + len(adu), 0, 0, 64, 6, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    return b"\2" * 6 + smac + b"\x08\x00" + ip + tcp + adu


def test_converter_joins_requests_responses_and_relayed_copies(tmp_path):
    read, reply = struct.pack(">BHH", 3, 4, 2), b"\x03\x04\0\1\0\2"
    packets = [(1.0, _frame(HMI, PLC, 5000, 502, 7, read)),
               (1.3, _frame(HMI, PLC, 5000, 502, 7, read, smac=b"\3" * 6)),       # relayed copy
               (1.4, _frame(PLC, HMI, 502, 5000, 7, reply)),
               (1.5, _frame(PLC, HMI, 502, 5000, 7, reply, smac=b"\3" * 6)),
               (2.0, _frame(HMI, PLC, 5000, 502, 8, read, seq=2))]                # never answered
    path = tmp_path / "t.pcap"
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, raw in packets:
            f.write(struct.pack("<IIII", int(ts), round(ts % 1 * 1e6), len(raw), len(raw)) + raw)
    df = extract_transactions(str(path))
    assert list(df.copies) == [2, 1] and list(df.answered) == [1, 0]
    assert abs(df.latency_ms[0] - 500) < 0.1 and df.start_addr[0] == 4


def test_summary_must_match_the_measurements():
    base = {"req_rate": {"normal_p2": 0.9, "normal_median": 1.1, "normal_p98": 1.8},
            "latency_mean": {"normal_p2": 3, "normal_median": 4, "normal_p98": 4.5}}
    alert = {"src_ip": BAD, "dst_ip": PLC, "severity": "critical", "models": ["m"], "first_seen": 0,
             "last_seen": 2, "mitre_hint": "T0814 Denial of Service",
             "evidence": {"top_deviating_features": {"req_rate": 53.8}}}
    assert "slower" in check_summary("The requests came more slowly than usual.", alert, base)
    assert check_summary("The requests came much faster than usual.", alert, base) is None
    assert "seconds" in check_summary("It had a mean latency of 24.468 seconds.", alert, base)
    empty = {**alert, "evidence": {"top_deviating_features": {}}}
    assert "faster" in check_summary("The PLC received more requests than usual.", empty, base)
    assert "request rate (requests/s) = 53.8 (above normal" in template(alert, baselines=base)
