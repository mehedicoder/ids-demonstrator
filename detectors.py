"""Method 1 (Isolation Forest) and an optional allow-list write rule.

Every detector emits events in one schema so the aggregator is model-agnostic:
    {event_id, ts, model_id, src_ip, dst_ip, protocol, score 0-1, is_anomaly, context}
"""
import uuid

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from config import FEATURES, PCT_POINTS, calibrate


class ModbusIsolationForest:
    """One-class statistical detector, trained on benign windows only."""
    model_id = "modbus-iforest-v1"

    def fit(self, X_benign, calib=None):
        self.scaler = StandardScaler().fit(X_benign)
        self.model = IsolationForest(n_estimators=200, random_state=0).fit(self.scaler.transform(X_benign))
        ref = self.scaler.transform(calib if calib is not None else X_benign)
        raw = -self.model.score_samples(ref)
        self.p50, self.p98, self.p995 = np.percentile(raw, [50, *PCT_POINTS])
        # features constant in benign data: the forest can never split on them, so they
        # must not appear in the explanation either
        self.dead = self.scaler.var_ == 0
        return self

    def raw_scores(self, win_df):
        return -self.model.score_samples(self.scaler.transform(win_df[FEATURES].values))

    def detect(self, win_df, threshold="p98"):
        z = self.scaler.transform(win_df[FEATURES].values)   # already z-scores vs benign
        z[:, getattr(self, "dead", self.scaler.var_ == 0)] = 0
        scores = calibrate(self.raw_scores(win_df), self.p50, self.p98, self.p995)
        flag = 0.5 if threshold == "p98" else 1.0
        events = []
        for i, (_, w) in enumerate(win_df.iterrows()):
            top = np.argsort(-np.abs(z[i]))[:3]
            events.append({
                "event_id": str(uuid.uuid4()), "ts": float(w.t_start), "model_id": self.model_id,
                "src_ip": w.src_ip, "dst_ip": w.dst_ip, "protocol": "modbus",
                "score": round(float(scores[i]), 3), "is_anomaly": bool(scores[i] >= flag),
                "context": {
                    "dominant_function_code": int(w.dominant_fc),
                    "top_deviating_features": {FEATURES[j]: round(float(w[FEATURES[j]]), 3) for j in top},
                    "request_fraction": round(float(w.get("request_fraction", 0.5)), 3),
                    "ground_truth": w.label,
                },
            })
        return events

    def save(self, path):
        joblib.dump(self, path)

    @staticmethod
    def load(path):
        return joblib.load(path)


class ModbusWriteRule:
    """Non-ML rule: write *requests* from a host not on the allow-list. Shows the
    aggregator fusing an ML model with a rule.

    Needs the `write_requests` column of window_features(). Write responses are not
    counted: a PLC answering a legitimate write is not an unauthorised writer."""
    model_id = "modbus-write-allowlist-rule"
    mitre = "T0855 Unauthorized Command"

    def __init__(self, allowed_writers):
        self.allowed = {ip.strip() for ip in allowed_writers if ip.strip()}

    def detect(self, win_df, threshold="p98"):
        if "write_requests" not in win_df.columns:
            raise ValueError("window_features() output has no write_requests column")
        hits = win_df[(win_df.write_requests > 0) & ~win_df.src_ip.isin(self.allowed)]
        events = []
        for _, w in hits.iterrows():
            events.append({
                "event_id": str(uuid.uuid4()), "ts": float(w.write_ts), "model_id": self.model_id,
                "src_ip": w.src_ip, "dst_ip": w.dst_ip, "protocol": "modbus",
                "score": 1.0, "is_anomaly": True,
                "context": {"rule": "write request from unauthorised host",
                            "dominant_function_code": int(w.dominant_fc),
                            "write_requests": int(w.write_requests),
                            "write_function_code": int(w.write_fc),
                            "mitre": self.mitre,
                            "ground_truth": w.label},
            })
        return events