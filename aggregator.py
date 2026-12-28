"""Aggregator: groups detector events into incidents, fuses scores, assigns severity,
and attaches a MITRE ATT&CK for ICS hint.

Alert schema:
{alert_id, first_seen, last_seen, src_ip, dst_ip, protocol, severity, fused_score,
 n_events, n_windows, models, mitre_hint, evidence, ground_truth, explanation}
"""
import json
import uuid
from collections import Counter

import numpy as np

FC_NAMES = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
            4: "Read Input Registers", 5: "Write Single Coil", 6: "Write Single Register",
            15: "Write Multiple Coils", 16: "Write Multiple Registers", 43: "Read Device ID"}

FLOOD_FACTOR = 10        # times the highest normal request rate
SCAN_ADDRESSES = 5       # distinct registers nobody reads in normal traffic
RELAY_SHARE = 0.5        # share of windows in which requests appear on the wire twice

UNCLASSIFIED = "Unclassified anomaly"


def mitre_hint(windows, new_conn, writes, normal_rate):
    """Technique suggested by an incident's evidence, most specific first.
    Routine writes are normal, so T0855 only ever comes from the write rule."""
    if writes:
        return writes[0]["context"]["mitre"]
    unknown = {x for e in new_conn for x in e["context"]["unknown_addresses"]}
    if len(unknown) >= SCAN_ADDRESSES:           # before the flood check: scans are fast too
        return "T0846 Remote System Discovery"
    feats = [e["context"]["features"] for e in windows if "features" in e["context"]]
    if feats:
        if sum(f["req_rate"] > FLOOD_FACTOR * normal_rate for f in feats) >= len(feats) / 2:
            return "T0814 Denial of Service"
        if sum(f["mean_copies"] >= 1.5 for f in feats) >= RELAY_SHARE * len(feats):
            return "T0830 Adversary-in-the-Middle"
        if sum(f["exception_rate"] > 0.3 for f in feats) >= len(feats) / 2:
            return "T0846 Remote System Discovery"
    if new_conn:   # a new host sending only requests the PLC normally receives
        return "T0831 Manipulation of Control (possible replay)"
    return UNCLASSIFIED


def severity(n_models, n_windows, new_conn, writes, hint):
    """Both ML models watch the same windows, so their agreement counts less than a second
    kind of evidence (a rule, or a recognised attack pattern) and less than persistence."""
    if writes or (new_conn and n_windows >= 3):
        return "critical"
    if new_conn:
        return "high"
    if hint != UNCLASSIFIED and n_windows >= 2:
        return "critical" if n_models >= 2 and n_windows >= 5 else "high"
    if n_windows >= 5 and n_models >= 2:
        return "medium"
    return "low"


def typical_event(windows):
    """The window closest to the incident's median features; it supplies the evidence. The most
    extreme window is often at the edge, where it mixes two kinds of traffic and describes
    neither. Prefers Method 2 events, which also carry a reconstruction error."""
    windows = [e for e in windows if "reconstruction_error" in e["context"]] or windows
    if not all("features" in e["context"] for e in windows):
        return max(windows, key=lambda e: e["score"])
    M = np.log1p([list(e["context"]["features"].values()) for e in windows])
    spread = M.std(axis=0) + 1e-6
    return windows[int((np.abs(M - np.median(M, axis=0)) / spread).sum(axis=1).argmin())]


class Aggregator:
    def __init__(self, gap_seconds=10.0, normal_rate=5.0):
        """normal_rate: highest normal request rate (requests/s), from the benign windows."""
        self.gap, self.normal_rate = gap_seconds, normal_rate
        self.events = []

    def ingest(self, events):
        self.events += [e for e in events if e["is_anomaly"]]

    def alerts(self):
        # both directions of a conversation belong together
        by_pair = {}
        for e in sorted(self.events, key=lambda e: e["ts"]):
            by_pair.setdefault((*sorted((e["src_ip"], e["dst_ip"])), e["protocol"]), []).append(e)
        out = []
        for (_, _, proto), evs in by_pair.items():
            group, end = [], None
            for e in evs:
                if group and e["ts"] - end > self.gap:      # quiet for a while: incident over
                    out.append(self._make_alert(proto, group))
                    group, end = [], None
                group.append(e)
                e_end = e.get("ts_end", e["ts"])
                end = e_end if end is None else max(end, e_end)
            out.append(self._make_alert(proto, group))
        return sorted(out, key=lambda a: a["first_seen"])

    def _make_alert(self, proto, group):
        models = sorted({e["model_id"] for e in group})
        writes = [e for e in group if "write_requests" in e["context"]]
        new_conn = [e for e in group if "unknown_addresses" in e["context"]]
        windows = [e for e in group if "rule" not in e["context"]]
        n_windows = len({(e["src_ip"], e["dst_ip"], e["ts"]) for e in windows})
        ml_models = {e["model_id"] for e in windows}
        hint = mitre_hint(windows, new_conn, writes, self.normal_rate)
        top = max(group, key=lambda e: e["score"])
        lead = typical_event(windows) if windows else top
        ctx = lead["context"]
        fc = ctx["dominant_function_code"]
        evidence = {"function_code": FC_NAMES.get(fc, f"FC{fc}"),
                    "top_deviating_features": ctx.get("top_deviating_features", {})}
        if "reconstruction_error" in ctx:
            evidence["reconstruction_error"] = ctx["reconstruction_error"]
        rules = []
        if new_conn:
            unknown = sorted({x for e in new_conn for x in e["context"]["unknown_addresses"]})
            rules.append({"finding": new_conn[0]["context"]["rule"],
                          "requests": sum(e["context"]["requests"] for e in new_conn),
                          "registers_never_read_normally": len(unknown)})
        if writes:
            wfc = writes[0]["context"]["write_function_code"]
            evidence["function_code"] = FC_NAMES.get(wfc, f"FC{wfc}")
            rules.append({"finding": writes[0]["context"]["rule"], "writer": writes[0]["src_ip"],
                          "target": writes[0]["dst_ip"],
                          "write_requests": sum(e["context"]["write_requests"] for e in writes)})
        if rules:
            evidence["rules"] = rules
        truths = Counter(e["context"]["ground_truth"] for e in group)
        attacks = {t: n for t, n in truths.items() if t != "benign"}
        truth = min(attacks, key=lambda t: (-attacks[t], t)) if attacks else "benign"  # ties: smallest id
        src = writes[0] if writes else new_conn[0] if new_conn else top
        return {
            "alert_id": str(uuid.uuid4()),
            "first_seen": group[0]["ts"],
            "last_seen": max(e.get("ts_end", e["ts"]) for e in group),
            "src_ip": src["src_ip"], "dst_ip": src["dst_ip"], "protocol": proto,
            "severity": severity(len(ml_models), n_windows, new_conn, writes, hint),
            "fused_score": round(min(1.0, top["score"] * (1 + 0.15 * (len(models) - 1))), 3),
            "n_events": len(group), "n_windows": n_windows, "models": models,
            "mitre_hint": hint, "evidence": evidence,
            "ground_truth": truth, "ground_truths": dict(sorted(truths.items())),
            "explanation": None,
        }


def write_jsonl(alerts, path):
    with open(path, "w") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")
