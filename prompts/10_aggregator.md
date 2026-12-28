# 10 - `aggregator.py`

Create `Aggregator(gap_seconds=10.0, normal_rate=5.0)`; `normal_rate` is the highest normal
request rate. `ingest(events)` keeps anomalies, `alerts()` returns incidents by time.

## Grouping
Group by unordered host pair and protocol. Start a new incident after a gap of more than
`gap_seconds`. Test that EVERY incident becomes an alert, not only the last one per pair.

## MITRE hint: check from top to bottom, stop at the first match
1. The write rule fired -> T0855
2. New host pair using 5 or more registers never used in benign traffic -> T0846
3. Request rate above 10 x `normal_rate` in at least half the windows -> T0814
4. `mean_copies >= 1.5` (requests relayed) in at least half the windows -> T0830
5. `exception_rate > 0.3` (many error replies) in at least half the windows -> T0846
6. New host pair, nothing above fits -> T0831 (possible replay)
7. Nothing fits -> `Unclassified anomaly``

## Severity
- critical: write rule, new connection with 3+ windows, or a hint with 2 models and 5+ windows
- high: any other new connection, or a hint with 2+ windows
- medium: no hint, but 2 models and 5+ windows
- low: everything else

## Alert fields
`alert_id, first_seen, last_seen, src_ip, dst_ip, protocol, severity, fused_score, n_events,
n_windows, models, mitre_hint, evidence, ground_truth, ground_truths, explanation`
- `src_ip`, `dst_ip`: from the write rule's event, else the connection rule's event, else the
  event with the highest score.
- `evidence`: function code, most unusual features and reconstruction error, all from ONE
  typical window (closest to the incident's median), plus the findings of the rules. If the
  write rule fired, show the write function code.
- `ground_truth`: the most common attack label in the incident (on a tie, the smallest ID), or
  `benign` if there is none. `ground_truths`: number of events per label. For checking only.
- `fused_score = min(1, max_score * (1 + 0.15 * (n_models - 1)))`: the highest score, raised by
  15% for each extra detector or rule that agrees. For information; `severity` ignores it.

Also write `write_jsonl(alerts, path)`.
