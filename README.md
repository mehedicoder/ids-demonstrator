# ModbusTrace — IDS Demonstrator

One-class anomaly detection for Modbus/TCP. Two detectors, trained on benign traffic only,
plus two allow-list rules; combined into alerts and optionally explained by a local small
language model.

```
PCAP ── icssim_to_csv.py ── features.py ─┬─ Method 1  Isolation Forest ──┐
        (one row per                     ├─ Method 2  CNN-BiLSTM AE ─────┤
         transaction)                    └─ rules: connections, writes ──┤
                                                                         ▼
                                        aggregator.py (incidents + MITRE ATT&CK for ICS)
                                                                         ▼
                                        explain.py (local SLM) ── out/alerts.jsonl
```

## Quickstart

```bash
pip install -r requirements.txt
python icssim_to_csv.py data/pcap/benign.pcap --out data/benign.csv
python icssim_to_csv.py data/pcap/attack.pcap data/attack_log.csv --out data/attack.csv
python evaluate.py                      # detection rates and false alarms
python run_demo.py --explain            # alerts, explained by Ollama
```

`run_demo.py --explain-template` needs no language model, `--no-autoencoder` needs no torch.
Without captures: `python generate_data.py` writes synthetic CSVs to `data/synthetic/`. They
are far easier than real traffic, so do not quote results from them.

CSVs made by the old converter are refused (they have separate response rows): convert again.

## Results on the real captures

`python evaluate.py`, threshold p99.5. Share of 10-transaction windows flagged. "Original" is
the first version, on the same captures and attack log; it used separate request and response
windows, so its window counts differ.

| | Method 1 original | Method 1 | Method 2 original | Method 2 (3 seeds) |
|---|---|---|---|---|
| T0814 DoS flood | 49.2% | **100%** | 49.2% | **100%** |
| T0830 man in the middle | 37.6% | **100%** | 67.8% | **100%** |
| T0855 command injection | 100% | 100% | 100% | 100% |
| T0831 replay | 0.1% | 26.2% | 2.9% | **81–90%** |
| benign windows of the attack capture | 0.29% | 0.36% | 2.49% | 0.8% |
| ... only the periods without an attack | | 0.2% | | 0.7% |

Full output: `results/`.

Alerts (2.5 h): 8 high/critical, all of them real attacks, each with a fitting technique. A
further 64 low/medium alerts are on benign-labelled traffic (51 of them away from any attack,
about 20 per hour).

**What these numbers do not show**

- There is only one attack capture, and it was used while improving the code. Expect somewhat
  weaker results elsewhere; confirm on a new capture before quoting them as final.
- `port-scan`, `ip-scan` and the two `quietpair` replays contain **no Modbus transaction at
  all**, only ARP or TCP connection attempts. No method here can see them.
- Method 1 cannot see the replay sent by the attacker (1.2%). It copies the HMI's requests at
  the HMI's pace, so its window statistics are normal. Its 26% comes from the relayed HMI
  traffic at the start of that attack. Method 2 and the connection rule do catch it.

## How it works

**Transactions.** The converter joins each request with its response, and counts how often the
request was on the wire. A relayed connection shows up as `copies` = 2 and a long latency.

**Method 1** (`detectors.py`): Isolation Forest on 11 statistics per window, plus a term that
grows with the distance outside the benign range. Trees alone cannot tell "slightly above
normal" from "100 times normal".

**Method 2** (`autoencoder.py`): reconstruction error of the transaction sequence, averaged
over 3 networks. A single network's replay detection ranged from 48% to 99% (at p98)
depending on its random seed.

**Both** train on windows from every start position (`TRAIN_STEP = 1`). HMI-1 polls PLC-2 in
cycles of 5 requests; with a stride of 5, training only ever saw one phase of the cycle, and a
capture starting at another phase was flagged as foreign (25% false alarms in Method 2). Rare
connections are repeated in training and get their own threshold, never below the general one.

**Rules**: a connection never seen in benign traffic, and a write from a host that does not
normally write. They check single records, so a host with fewer than 10 messages is covered.

**Severity**: critical/high needs a rule or a recognised attack pattern. Unusual but
unexplained traffic from known hosts is at most medium.

**Explanations**: the SLM only writes the summary. It is replaced by the template if it claims
a direction ("slower") the measurements do not support, or gives a response time in seconds.

## Options

| | |
|---|---|
| `--threshold p98` | more sensitive, about 3x more flagged windows |
| `--min-windows 1` | also show incidents of 1–2 windows |
| `--allowed-writers a,b` | set the writers by hand instead of learning them |
| `--no-rule` | Methods 1 and 2 only |
| `--bert` | experimental, **not reliable**: 0% of flood windows on synthetic data |
| `evaluate.py --ae-seeds 0,10,20` | spread of Method 2 over random seeds |

## Files

```
config.py          constants, MITRE map, thresholds, balanced sampling
icssim_to_csv.py   PCAP + attack log -> transaction CSV
features.py        transactions -> window statistics / sequences
detectors.py       Method 1 + allow-list rules
autoencoder.py     Method 2
aggregator.py      events -> incidents, severity, MITRE hint
explain.py         explanations (Ollama, with template fallback)
evaluate.py        evaluation, shared training code
run_demo.py        end-to-end demo
bert_analyzer.py   experimental, off by default
generate_data.py   synthetic data
tests/             python -m pytest tests
results/           output of the current version; results/old/ of the first one
prompts/           prompts for the first version
```
