# 07 - `detectors.py` (Method 1 and rules)

Common event schema for all detectors: `event_id, ts, ts_end, model_id, src_ip, dst_ip, protocol,
score (0-1), is_anomaly, context`. Return events for anomalies only. Set an event's time to the time 
of the LAST message in its window. The window can only be judged once it is complete. 
Also, a window may contain messages from before and after a long pause.
Using its full time span would make the aggregator merge two separate incidents.
`context` holds `dominant_function_code` and `ground_truth` (the true label from the attack log:
use it only to check results, and never send it to the language model that writes the explanations).

## `ModbusIsolationForest` (`modbus-iforest-v2`)
- Input: `FEATURES`, log1p for `LOG_FEATURES`, standardised, spread floored at 0.01.
- `fit(train_w, cal_w)`: 200 trees, trained on a `balanced_sample`: use at most 20,000 windows
  from each connection, and repeat the windows of rare connections to reach about 500.
  `Thresholds` from the calibration and training windows.
- Raw score = `-score_samples + 0.1 * log1p(distance outside the benign range)`, where the
  range is the 0.1 to 99.9 percentile of training. Add a code comment explaining the reason:
  a tree only checks whether a value is above or below a limit, not how far above. 
  Without the extra distance term, a flood with 100 times the normal request rate would score about 
  the same as a rate slightly above normal.
- `raw_scores`, `scores`, `detect(win_df, "p98"|"p995")`, `save`, `load` (trusted files only).
- `contexts(win_df)`: evidence per window, the top 3 deviating features and all features.

## Two rules (yes/no checks, no machine learning)

1. `ModbusWriteRule(allowed_writers)`
   - Fires when a host that is not in `allowed_writers` sends a write command.
   - Technique: always T0855.
   - Context fields: `rule` (text), `write_requests` (count), `write_function_code`, `mitre`.
2. `ModbusConnectionRule().fit(benign)`
   - Fires when two hosts communicate that never did in benign traffic. This catches a replay:
     its messages look normal, only the sender is unusual.
   - Technique: none; the aggregator decides.
   - Context fields: `rule` (text), `requests` (count), `unknown_addresses` (registers never
     used on that server in benign traffic).

The following applies to rule 1 and rule 2:
- Check every message on its own; do not wait for a full window of 10 messages.
- Combine all matches of a connection in the same 5-second slot into one event.
- The score is always 1.0.
