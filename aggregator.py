"""Aggregator: groups detector events into incidents, fuses scores, assigns severity,
and attaches a MITRE ATT&CK for ICS hint.

Alert schema:
{alert_id, first_seen, last_seen, src_ip, dst_ip, protocol, severity, fused_score,
 n_events, models, mitre_hint, evidence, ground_truth, explanation}
"""

import json
import uuid
from collections import Counter, defaultdict

FC_NAMES = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers",
            4: "Read Input Registers", 5: "Write Single Coil", 6: "Write Single Register",
            15: "Write Multiple Coils", 16: "Write Multiple Registers", 43: "Read Device ID"}


def mitre_hint(ctx):
    """Guess a technique from a statistical model's context. Writes are not guessed
    here: routine writes are normal, so T0855 comes only from the write rule."""
    f = ctx.get("top_deviating_features", {})
    if f.get("req_rate", 0) > 50:
        return "T0814 Denial of Service"
    if f.get("addr_span", 0) > 100 or f.get("exception_rate", 0) > 0.3:
        return "T0846 Remote System Discovery"
    return "Unclassified anomaly"


class Aggregator:
    def __init__(self, gap_seconds=10.0):
        self.gap = gap_seconds
        self.events = []

    def ingest(self, events):
        self.events += [e for e in events if e["is_anomaly"]]

    def alerts(self):
        # group both directions of a conversation (request and response streams) together
        by_pair = {}
        for e in sorted(self.events, key=lambda e: e["ts"]):
            a, b = sorted((e["src_ip"], e["dst_ip"]))
            key = (a, b, e["protocol"])
            if key not in by_pair:
                by_pair[key] = []
            by_pair[key].append(e)
        out = []
        for (src, dst, proto), evs in by_pair.items():
            group = [evs[0]]
            for e in evs[1:] + [None]:
                if e is not None and e["ts"] - group[-1]["ts"] <= self.gap:
                    group.append(e)
                    continue
            out.append(self._make_alert(src, dst, proto, group))
            group = [e] if e is not None else []
        return sorted(out, key=lambda a: a["first_seen"])

    @staticmethod
    def _direction(group):
        """Report alerts as requester -> responder (e.g. attacker -> PLC).
        A rule event knows its writer. Otherwise each event votes with its window's
        request_fraction: mostly requests -> its src is the requester; mostly responses
        -> its dst is. Without votes, keep the strongest event's direction."""
        writers = [e for e in group if "mitre" in e["context"]]
        if writers:
            return writers[0]["src_ip"], writers[0]["dst_ip"]
        votes = {}
        for e in group:
            rf = e["context"].get("request_fraction")
            if rf is not None and rf != 0.5:
                requester = e["src_ip"] if rf > 0.5 else e["dst_ip"]
                votes[requester] = votes.get(requester, 0) + abs(rf - 0.5)
        top = max(group, key=lambda e: e["score"])
        if votes:
            requester = max(votes, key=votes.get)
            other = top["dst_ip"] if requester == top["src_ip"] else top["src_ip"]
        return top["src_ip"], top["dst_ip"]

    def _make_alert(self, src, dst, proto, group):
        models = sorted({e["model_id"] for e in group})
        max_score = max(e["score"] for e in group)
        fused = min(1.0, max_score * (1 + 0.15 * (len(models) - 1)))
        sev = ("critical" if fused >= 0.95 and len(group) >= 5 else
               "high" if fused >= 0.8 else "medium" if fused >= 0.6 else "low")
        if len(group) < 3 and len(models) == 1:
            sev = "low"
        ml = [e for e in group if "top_deviating_features" in e["context"]]
        lead = max(ml or group, key=lambda e: e["score"])["context"]
        fc = lead.get("dominant_function_code")
        # a rule that knows its technique outranks the feature-based guess
        rule_hint = next((e["context"]["mitre"] for e in group if "mitre" in e["context"]), None)
        # Ensure truths is a Counter (handle edge cases)
        # Get ground_truth values from all events in the group
        ground_truths = [e["context"].get("ground_truth", "unknown") for e in group]
        # Convert to Counter, handling empty case
        if ground_truths:
            truths = Counter(ground_truths)
        else:
            truths = Counter(["benign"])  # default
        truth = next((t for t, _ in truths.most_common() if t != "benign"), "benign")
        src, dst = self._direction(group)
        writers = [e for e in group if "mitre" in e["context"]]
        # Find the highest-scoring BERT event in the group for sequence evidence
        bert_events = [e for e in group if e.get("model_id") == "modbus-packet-bert-v1"]
        if bert_events:
            best_bert = max(bert_events, key=lambda e: e["score"])
            # Extract sequence evidence from the BERT event's context
            seq_ctx = best_bert.get("context", {})
            sequence_evidence = {
                "dominant_function_code": seq_ctx.get("dominant_function_code"),
                "mean_perplexity": seq_ctx.get("mean_perplexity"),
                "max_perplexity": seq_ctx.get("max_perplexity"),
                "unk_fraction": seq_ctx.get("unk_fraction"),
                "surprising_records": seq_ctx.get("surprising_records", []),
            }
        else:
            sequence_evidence = {}
        evidence = {"function_code": FC_NAMES.get(fc, f"FC{fc}"),
                    **{k: v for k, v in lead.items()
                       if k not in ("ground_truth", "dominant_function_code", "request_fraction")}}
        if writers:  # the rule's facts outrank the window statistics
            wfc = writers[0]["context"].get("write_function_code", 16)
            evidence["function_code"] = FC_NAMES.get(wfc, f"FC{wfc}")
            evidence["rule"] = {"finding": writers[0]["context"]["rule"],
                                "writer": writers[0]["src_ip"], "target": writers[0]["dst_ip"],
                                "write_requests": sum(e["context"]["write_requests"] for e in writers)}
        evidence["sequence_evidence"] = sequence_evidence
        confirmed = False
        has_bert = "modbus-packet-bert-v1" in models
        has_ae = "modbus-cnn-bilstm-ae-v1" in models
        if has_bert and has_ae:
            confirmed = True
        return {
            "alert_id": str(uuid.uuid4()),
            "first_seen": group[0]["ts"], "last_seen": group[-1]["ts"],
            "src_ip": src, "dst_ip": dst, "protocol": proto,
            "severity": sev, "fused_score": round(fused, 3), "n_events": len(group),
            "models": models, "mitre_hint": rule_hint or mitre_hint(lead),
            "evidence": evidence,
            "ground_truth": truth, "explanation": None,
            "confirmed": confirmed,
        }


def write_jsonl(alerts, path):
    with open(path, "w") as f:
        for a in alerts:
            f.write(json.dumps(a) + "\n")