# 11 - `explain.py`

Create `explain.py` to explain an alert to a plant operator. The local SLM writes ONLY the
"What happened" summary. Observed values, false alarm judgment, urgency and steps always come
from a deterministic template.

## Model and privacy
- Ollama, `llama3.2`, `http://localhost:11434/api/generate`, temperature 0.2, 160 tokens;
  override with `OLLAMA_MODEL` and `OLLAMA_URL`.
- Asset roles: `.11` PLC-1, `.12` PLC-2, `.21` HMI-1, `.22` and `.23` operator HMIs; override
  with `ASSETS_JSON`. Any other host is an "unknown host".
- Local endpoint: real IPs. Remote endpoint: replace every IP with a pseudonym.
- Never ever send `ground_truth`.

## Measurements
- Code, not the model, compares values with the benign range (2nd to 98th percentile):
  above, below or within normal. Leave values within normal out of the text.
- Use names with units, e.g. `response time (ms)`, `request rate (requests/s)`.
- Python compares each value with benign traffic; the language model must not do this itself.
  Below the 2nd percentile = `below normal`, above the 98th = `above normal`, otherwise
  `within normal`.
- List only values that are above or below normal under "Observed values".
- Show readable names with units instead of field names, e.g. `response time (ms)` instead of
  `latency_mean`, so that nobody has to guess the unit.

## Reject the summary and use the template if it
- says faster or slower and the measurements do not support it, or there are none
- gives a response time in seconds
- gives advice, uses a data field name, names a host not in the alert, or exceeds 90 words

## Template
Technique name and steps per MITRE ID. "Unlikely a false alarm" if a rule fired, naming the
finding; "cannot tell" without evidence. Never advise blocking or isolating a known host.

## API
`build_explanation(alert, use_llm=False, model=None, url=None, timeout=60, baselines=None,
assets=None)` returns `{text, technique, source ("slm"|"template"), latency_s, local,
slm_rejected}`. `explain(alert, **kw)` returns only the text.
