# 11 — `explain.py` (M5 explanation layer)

Create `explain.py` to turn an aggregated, MITRE-mapped incident into a plain-language explanation for operators. Keep processing on-premises: use a local Ollama model when reachable, otherwise use a deterministic template.

## Ollama configuration

- Default model: `llama3.2`
- Default endpoint: `http://localhost:11434/api/generate`
- Allow overrides through `OLLAMA_MODEL` and `OLLAMA_URL`.
- Use request options `temperature=0.2` and `num_predict=300`.

## Asset inventory and privacy

Maintain an IP-to-role asset inventory with these ICSSIM defaults:

- `.11` → PLC-1
- `.12` → PLC-2
- `.21` → HMI-1 (monitoring)
- `.22` and `.23` → operator HMIs that write setpoints

Load inventory overrides from the JSON file named by `ASSETS_JSON`. For hosts absent from the inventory, use the role `"unknown host (not in asset inventory)"`. Do not list the attacker.

- For a local endpoint (`localhost`, `127.0.0.1`, or `::1`), send real IPs with their roles.
- For any nonlocal endpoint, replace every IP in the payload—including IPs nested in evidence—with consistent pseudonyms such as `PLC-2` and `unknown-host-1`.
- Never send `ground_truth`.

## Payload

Include:

- Source and target (`ip`, `role`)
- `severity`, `fused_score`, `n_events`, `models`, `mitre_hint`, `protocol`, and `duration`
- The incident evidence

For every deviating feature value, include its benign normal range from `baselines` in this form:

`{value, normal_median, normal_p98}`

## Explanation requirements

Use only facts present in the alert and baselines. Never invent hosts, techniques, or values; explicitly state when the available facts are insufficient.

Limit explanations to 120 words and four sections:

1. What happened — identify hosts by IP and role.
2. Is it likely a false alarm? — compare each value with its normal range. Severity alone is not evidence.
3. Urgency.
4. What to do now — no more than three steps.

Never advise disconnecting, isolating, shutting down, or rebooting a PLC or HMI. Any controller changes must be agreed with the control-room operator. Blocking an unknown host at the switch or firewall is permitted.

## Template fallback

Use a deterministic template when Ollama is unavailable. It is also the reference for checking SLM faithfulness:

- Provide a technique name and up to four response steps for each technique.
- Name hosts with their roles.
- When baselines are available, describe each value as above, below, or near its normal range.
- Include false-alarm assessment, urgency, and response steps.

## Public API

Implement:

`build_explanation(alert, use_llm=False, model=None, url=None, timeout=60, baselines=None, assets=None)`

Return:

`{text, technique, source, latency_s, local}`

Use `"llm"` or `"template"` for `source`.

Also implement `explain(alert, **kw)` as a wrapper that returns only the explanation text.