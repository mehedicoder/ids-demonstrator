"""Method 1 (Isolation Forest) and two allow-list rules.

Every detector emits events in one schema so the aggregator is model-agnostic:
    {event_id, ts, ts_end, model_id, src_ip, dst_ip, protocol, score 0-1, is_anomaly, context}
detect() returns events for the anomalous windows only.
"""
import uuid
from collections import Counter

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from config import FEATURES, LOG_FEATURES, WRITE_FC, Thresholds, balanced_sample, pair_keys

RULE_BUCKET_S = 5.0      # one rule event per connection and time slot


def make_events(model_id, meta, scores, flag, contexts):
    """Events for the windows whose calibrated score reaches `flag`. An event is dated when its
    window completes: that is when it can be detected, and a window that spans a long pause
    would otherwise tie two unrelated incidents together."""
    out = []
    for i in np.flatnonzero(scores >= flag):
        w = meta.iloc[i]
        out.append({
            "event_id": str(uuid.uuid4()), "ts": float(w.t_end), "ts_end": float(w.t_end),
            "model_id": model_id, "src_ip": w.src_ip, "dst_ip": w.dst_ip, "protocol": "modbus",
            "score": round(float(scores[i]), 3), "is_anomaly": True, "context": contexts(i)})
    return out


class ModbusIsolationForest:
    """One-class statistical detector, trained on benign windows only.

    raw score = isolation score + RANGE_WEIGHT * log1p(distance outside the benign range)

    The second term is needed because a tree cannot tell "slightly above everything seen in
    training" from "100 times above it": both end in the same leaf. A request flood, a
    300 ms relay delay or a feature that never varies in benign traffic (duplicate requests,
    exceptions) would otherwise score no higher than an ordinary edge case."""
    model_id = "modbus-iforest-v2"
    RANGE_WEIGHT = 0.1

    def __init__(self, seed=0):
        self.seed = seed

    @staticmethod
    def _matrix(win_df):
        return np.column_stack([np.log1p(win_df[f].values.astype(float)) if f in LOG_FEATURES
                                else win_df[f].values.astype(float) for f in FEATURES])

    def _z(self, win_df):
        return (self._matrix(win_df) - self.scaler.mean_) / self.sd

    def fit(self, train_w, cal_w):
        """train_w / cal_w: window_features() output of two separate benign periods."""
        self.scaler = StandardScaler().fit(self._matrix(train_w))
        # floor the spread so a feature that is constant in benign data stays usable
        self.sd = np.maximum(np.sqrt(self.scaler.var_), 1e-2)
        Z = self._z(train_w)
        self.lo, self.hi = np.percentile(Z, [0.1, 99.9], axis=0)
        sample = balanced_sample(train_w, cap=20000, floor=500, seed=self.seed)
        self.model = IsolationForest(n_estimators=200, random_state=self.seed).fit(Z[sample])
        self.thresholds = Thresholds().fit(self.raw_scores(cal_w), pair_keys(cal_w),
                                           self.raw_scores(train_w), pair_keys(train_w))
        return self

    def raw_scores(self, win_df):
        Z = self._z(win_df)
        outside = np.maximum(np.maximum(Z - self.hi, self.lo - Z), 0).max(axis=1)
        return -self.model.score_samples(Z) + self.RANGE_WEIGHT * np.log1p(outside)

    def scores(self, win_df):
        return self.thresholds.scores(self.raw_scores(win_df), pair_keys(win_df))

    def contexts(self, win_df):
        """i -> evidence for window i: the features furthest from their benign mean."""
        Z = np.abs(self._z(win_df))

        def ctx(i):
            w = win_df.iloc[i]
            top = [j for j in np.argsort(-Z[i])[:3] if Z[i, j] > 0]
            return {"dominant_function_code": int(w.dominant_fc),
                    "top_deviating_features": {FEATURES[j]: round(float(w[FEATURES[j]]), 3) for j in top},
                    "features": {f: round(float(w[f]), 3) for f in FEATURES},
                    "ground_truth": w.label}
        return ctx

    def detect(self, win_df, threshold="p98"):
        return make_events(self.model_id, win_df, self.scores(win_df),
                           0.5 if threshold == "p98" else 1.0, self.contexts(win_df))

    def save(self, path):
        joblib.dump(self, path)

    @staticmethod
    def load(path):
        """joblib files are pickles: only load files you trust."""
        return joblib.load(path)


def _slots(df):
    """(src, dst, records) per connection and RULE_BUCKET_S of time. Rules look at records,
    not windows, so a host that sends fewer than WINDOW messages is still checked."""
    slot = (df.ts // RULE_BUCKET_S).astype("int64")
    for (src, dst, _), g in df.groupby(["src_ip", "dst_ip", slot], sort=False):
        yield src, dst, g


def _rule_event(model_id, src, dst, g, context):
    bad = Counter(v for v in g.label if v != "benign")
    return {"event_id": str(uuid.uuid4()), "ts": float(g.ts.iloc[0]), "ts_end": float(g.ts.iloc[-1]),
            "model_id": model_id, "src_ip": src, "dst_ip": dst, "protocol": "modbus",
            "score": 1.0, "is_anomaly": True,
            "context": {**context, "dominant_function_code": int(g.func_code.mode().iloc[0]),
                        "ground_truth": min(bad, key=lambda k: (-bad[k], k)) if bad else "benign"}}


class ModbusWriteRule:
    """Non-ML rule: write requests from a host that is not an allowed writer."""
    model_id = "modbus-write-allowlist-rule"
    mitre = "T0855 Unauthorized Command"

    def __init__(self, allowed_writers):
        self.allowed = {ip.strip() for ip in allowed_writers if ip.strip()}

    def detect(self, df):
        bad = df[df.func_code.isin(WRITE_FC) & ~df.src_ip.isin(self.allowed)]
        return [_rule_event(self.model_id, src, dst, g, {
                    "rule": "write request from unauthorised host", "mitre": self.mitre,
                    "write_requests": len(g), "write_function_code": int(g.func_code.iloc[0])})
                for src, dst, g in _slots(bad)]


class ModbusConnectionRule:
    """Non-ML rule: Modbus traffic between two hosts that never talked in the benign data.

    Methods 1 and 2 judge HOW a connection behaves. A replay re-sends genuine requests at the
    genuine pace, so its behaviour is normal by construction; what is not normal is WHO sends
    it. In an OT network the set of connections is fixed, which makes this check precise."""
    model_id = "modbus-connection-allowlist-rule"

    def fit(self, benign_df):
        self.known = set(zip(benign_df.src_ip, benign_df.dst_ip))
        self.addresses = benign_df.groupby("dst_ip").start_addr.agg(set).to_dict()
        return self

    def detect(self, df):
        new = np.array([k not in self.known for k in pair_keys(df)], dtype=bool)
        return [_rule_event(self.model_id, src, dst, g, {
                    "rule": "connection never seen in benign traffic", "requests": len(g),
                    # read by the aggregator to tell a register scan from a replay
                    "unknown_addresses": sorted(int(x) for x in
                                                set(g.start_addr) - self.addresses.get(dst, set()))})
                for src, dst, g in _slots(df[new])]
