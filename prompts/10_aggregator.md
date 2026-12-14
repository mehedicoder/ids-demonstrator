# 10 — `aggregator.py`

Create `aggregator.py` to group detector events into incidents and map them to MITRE techniques.

## `Aggregator`

Initialize with `Aggregator(gap_seconds=10.0)`. Implement `ingest(events)` to retain anomalous events.

Implement `alerts()` to group events by unordered host pair and protocol, so both directions of a conversation belong to the same group. Split a group into separate incidents when consecutive events are more than `gap_seconds` apart.

### Direction

Report each alert as requester → responder:

- If a rule event is present, use writer → target.
- Otherwise, each event votes using its window’s `request_fraction`: if it is greater than `0.5`, the event’s `src_ip` is the requester; if less than `0.5`, its `dst_ip` is the requester.
- If there are no votes, use the direction of the highest-scoring event.

### Fusion and severity

Calculate the fused score as:

`fused = min(1, max_score × (1 + 0.15 × (n_models − 1)))`

Assign severity as follows:

- `critical` if `fused >= 0.95` and there are at least 5 events.
- `high` if `fused >= 0.8`.
- `medium` if `fused >= 0.6`.
- Otherwise, `low`.
- An incident with events from only one model and fewer than 3 events is always `low`.

### MITRE hint

- If a rule event is present, its `context["mitre"]` takes priority.
- Otherwise, derive the hint from the strongest statistical event’s evidence:
  - `req_rate > 50` → `T0814`
  - `addr_span > 100` or `exception_rate > 0.3` → `T0846`
  - Otherwise → `"Unclassified anomaly"`
- Do not infer `T0855` from statistical evidence of writes. Routine writes are normal; only the write rule can produce a `T0855` hint.

### Evidence and ground truth

- Include the function-code name and the strongest statistical event’s context, excluding `ground_truth`, `dominant_function_code`, and `request_fraction`.
- If the write rule fired, use the written function code and add:
  `rule = {finding, writer, target, write_requests}`
  where `write_requests` is summed across the incident.
- Set `ground_truth` to the most common non-benign event label, or `"benign"` if there are none. Make tie resolution deterministic and document the rule used.

Emit alerts with this schema:

`alert_id, first_seen, last_seen, src_ip, dst_ip, protocol, severity, fused_score, n_events, models, mitre_hint, evidence, ground_truth, explanation`

Implement `write_jsonl` and include Modbus function-code names.

Document this fusion limitation: the formula assumes models fail independently. If multiple models are weak on the same rare pattern, such as HMI writes, their agreement can inflate severity.