"""Local-SLM explanation layer (M5).

Turns an aggregated, MITRE-mapped incident into a plain-language explanation for an
operator. The explanation has four parts: what happened, observed values, false alarm /
urgency, and what to do. Only the first part is written by the local Ollama model: a short
readable summary. Everything an operator acts on (assessments, false-alarm judgement,
urgency, steps) comes from the deterministic template, so the model cannot get it wrong.
The summary is checked before use; if the model is unreachable or the summary fails the
check, the template writes that part too. `build_explanation` returns the text and
structured fields so the explanation layer can be evaluated.

Privacy: when the model endpoint is local (localhost / 127.0.0.1 / ::1) the alert goes
to it with real IP addresses and asset roles, since nothing leaves the site. If the
endpoint is ever remote, hosts are replaced by consistent pseudonyms (PLC-1, HMI-2,
unknown-host-1, ...) before sending. The ground-truth label is never sent.
"""
import json
import os
import re
import time
import urllib.parse
import urllib.request

# --- asset inventory: IP -> role -------------------------------------------------------
# Default is the ICSSIM testbed. For another plant, point ASSETS_JSON at a file such as
#   {"10.0.0.5": "PLC (filling line)", "10.0.0.20": "HMI (control room)"}
# The attacker is deliberately NOT listed: a host missing from the inventory is
# reported as "unknown host", which is what an operator would actually know.
DEFAULT_ASSETS = {
    "192.168.0.11": "PLC-1",
    "192.168.0.12": "PLC-2",
    "192.168.0.21": "HMI-1 (monitoring)",
    "192.168.0.22": "HMI-2 (operator, writes setpoints)",
    "192.168.0.23": "HMI-3 (operator, writes setpoints)",
}
UNKNOWN = "unknown host (not in asset inventory)"


def load_assets():
    path = os.getenv("ASSETS_JSON")
    if path and os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return DEFAULT_ASSETS


# per-technique operator guidance (used by the template and to check SLM faithfulness)
TECHNIQUES = {
    "T0846": ("Reconnaissance",
              ["Confirm whether the source host is meant to talk to this PLC.",
               "Check for a sequential scan of registers or addresses.",
               "Isolate the host if it is not an authorised engineering station.",
               "Preserve the capture for investigation."]),
    "T0814": ("Denial of Service",
              ["Check PLC responsiveness and operator HMI reachability.",
               "Rate-limit or block the flooding source at the switch/firewall.",
               "Verify the control process stayed within safe limits.",
               "Preserve the capture for investigation."]),
    "T0830": ("Adversary-in-the-Middle",
              ["Check the ARP tables of the PLC and HMI for duplicated MACs.",
               "Confirm no unexpected host is relaying traffic.",
               "Move the affected segment to static ARP if supported.",
               "Preserve the capture for investigation."]),
    "T0831": ("Manipulation/Replay",
              ["Identify the sending host; these requests should only come from the usual client.",
               "Compare recent commands with the normal operating sequence.",
               "Check whether identical requests are being re-sent.",
               "Verify setpoints and actuator states against the process plan.",
               "Preserve the capture for investigation."]),
    "T0855": ("Unauthorized Command",
              ["Identify which registers/coils were written and by whom.",
               "Confirm the writing host is an authorised controller.",
               "Verify actuator states are safe; revert unauthorised writes.",
               "Preserve the capture for investigation."]),
}

PROMPT = """You are an OT security analyst. Summarise this alert for a plant operator who
knows the process but is not a security expert. Use ONLY the facts in the alert. Do not
invent hosts, techniques or values.

Write 2 or 3 plain sentences (at most 70 words), no headings, no lists:
- which host talked to which, by IP address and role, and the kind of Modbus traffic;
- what was unusual, using the "assessment" given for each value (above, below or within
  normal) in everyday words. Never call something faster or slower unless its assessment
  says so, keep the units as given, and if there are no values say only that the pattern
  of requests was unusual;
- how long it lasted.

Do NOT give advice or next steps, do NOT judge whether it is a false alarm and do NOT
mention urgency: these are added separately. Do not use field names from the data.

ALERT:
{alert}"""


def _technique_id(alert):
    m = re.match(r"(T\d+)", alert.get("mitre_hint", ""))
    return m.group(1) if m else None


def is_local(url):
    host = urllib.parse.urlparse(url).hostname or ""
    return host in ("localhost", "127.0.0.1", "::1")


# feature -> name with its unit. Used in the text and in the model's input, so neither has to
# guess what a number means (latency was once reported in seconds instead of ms).
LABELS = {
    "req_rate": "request rate (requests/s)", "iat_std": "irregularity of request timing (s)",
    "read_fraction": "share of reads", "write_fraction": "share of writes",
    "unique_fc": "distinct function codes", "addr_span": "range of register addresses",
    "mean_quantity": "registers per request", "latency_mean": "response time (ms)",
    "exception_rate": "share of error replies", "unanswered_rate": "share of unanswered requests",
    "mean_copies": "times each request was on the wire",
}


def assess(value, b):
    """Compare a value with its normal range in code, so the language model never has to.
    Above: higher than the 98th percentile. Below: lower than the 2nd percentile (or, for
    older baselines without one, less than half the median). Otherwise within normal."""
    if value > b["normal_p98"]:
        return "above normal"
    low = b.get("normal_p2", b["normal_median"] / 2)
    if value < low:
        return "below normal"
    return "within normal"


def _with_normal_ranges(evidence, baselines):
    """Replace each deviating feature value by {value, normal range, assessment}."""
    ev = dict(evidence or {})
    feats = ev.get("top_deviating_features")
    if feats and baselines:
        ev["top_deviating_features"] = {
            LABELS.get(k, k): ({"value": v, **baselines[k], "assessment": assess(v, baselines[k])}
                if k in baselines else {"value": v})
            for k, v in feats.items()}
    return ev


def unknown_hosts(alert, assets):
    """Hosts of the alert that are not in the asset inventory (the only ones that may be blocked)."""
    return [ip for ip in (alert.get("src_ip"), alert.get("dst_ip")) if ip and ip not in assets]


# The summary must describe, not advise. Any of these means the model went beyond that.
ADVICE = re.compile(
    r"\b(block|isolat|disconnect|shut ?down|reboot|restart|firewall|whitelist|recommend|you should)"
    r"|\b(add|include)\w*\b[^.]{0,60}\b(inventory|allow-?list|list)\b"         # "add the host to the list"
    r"|\b(inventory|allow-?list)\b[^.]{0,60}\badd"                              # "the inventory to add ..."
    r"|(^|[.!?:]\s+)(review|investigate|check|verify|agree|consult|consider|ensure|confirm|contact|monitor)\b",
    re.I)
# names that only exist in the data the model was given, never in good prose
FIELDS = re.compile(r"\b(unknown_hosts|top_deviating_features|normal_p2|normal_p98|normal_median|ground_truth|"
                    r"normal_range_from|fused_score|n_events|n_windows|mitre_hint|duration_s|" + "|".join(LABELS) + r")\b")
IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
MAX_WORDS = 90


SLOWER = re.compile(r"\b(slow(er|ly)?|less (often|frequent\w*)|fewer|lower rate|(low|reduced) (request )?rate)\b", re.I)
FASTER = re.compile(r"\b(fast(er)?|quick(er|ly)|more (often|frequent\w*|requests)|higher rate|"
                    r"(high|increased) (request )?rate|large number|flood\w*|rapid\w*)\b", re.I)
WRONG_UNIT = re.compile(r"(latency|response time|delay)[^.]{0,60}?\d(\.\d+)?\s*(s|sec|seconds?)\b", re.I)


def contradiction(text, alert, baselines):
    """A direction or unit in the summary that the measured values do not support, or None.
    Response time counts as well: "slowly" may refer to late answers."""
    feats = (alert.get("evidence") or {}).get("top_deviating_features") or {}
    seen = {k: assess(v, baselines[k]) for k, v in feats.items() if baselines and k in baselines}
    slow = seen.get("req_rate") == "below normal" or seen.get("latency_mean") == "above normal"
    fast = seen.get("req_rate") == "above normal"
    if SLOWER.search(text) and not slow:
        return "said slower without evidence"
    if FASTER.search(text) and not fast:
        return "said faster without evidence"
    if WRONG_UNIT.search(text):
        return "gave a response time in seconds"
    return None


def check_summary(text, alert, baselines=None):
    """Reason the model's summary cannot be used, or None if it is fine."""
    wrong = contradiction(text, alert, baselines)
    if wrong:
        return wrong
    m = ADVICE.search(text)
    if m:
        return "gave advice (" + m.group(0).strip(" .:") + ")"
    if FIELDS.search(text):
        return "used a data field name (" + FIELDS.search(text).group(0) + ")"
    hosts = {alert.get("src_ip"), alert.get("dst_ip")}
    stray = [ip for ip in IP.findall(text) if ip not in hosts]
    if stray:
        return "named a host not in the alert (" + stray[0] + ")"
    if len(text.split()) > MAX_WORDS:
        return f"too long ({len(text.split())} words)"
    return None


def _clean_summary(text):
    """Drop headings or labels the model may add anyway, keep plain sentences."""
    text = re.sub(r"\*\*|__", "", text)
    text = re.sub(r"^\s*(here\b[^\n]*:\s*)?(\d[.)]\s*)?(what happened:?\s*)?", "", text, flags=re.I)
    return " ".join(line.strip() for line in text.splitlines() if line.strip())


def prepare(alert, local=True, assets=None, baselines=None):
    """The alert as the language model sees it: no ground truth, hosts with roles,
    feature values next to their benign normal range. Real IPs only when local."""
    assets = assets if assets is not None else load_assets()
    hosts = {"source": alert.get("src_ip"), "target": alert.get("dst_ip")}
    if local:
        named = {k: {"ip": ip, "role": assets.get(ip, UNKNOWN)} for k, ip in hosts.items()}
    else:                                   # remote endpoint: pseudonyms, role kept, IP hidden
        named, n_unknown = {}, 0
        for k, ip in hosts.items():
            if ip in assets:
                named[k] = {"ip": assets[ip].split(" ")[0], "role": assets[ip]}
            else:
                n_unknown += 1
                named[k] = {"ip": f"unknown-host-{n_unknown}", "role": UNKNOWN}
    keep = ("severity", "n_windows", "models", "mitre_hint", "protocol")
    out = {k: alert.get(k) for k in keep}
    out["duration_s"] = round(alert.get("last_seen", 0) - alert.get("first_seen", 0), 1)
    out["evidence"] = _with_normal_ranges(alert.get("evidence"), baselines)
    out["unknown_hosts"] = [named[k]["ip"] for k, ip in hosts.items() if ip and ip not in assets]
    if baselines and "_scope" in baselines:
        out["normal_range_from"] = baselines["_scope"]
    out = named | out
    if not local:                           # also hide IPs nested in the evidence (e.g. rule writer)
        alias = {ip: named[k]["ip"] for k, ip in hosts.items()}
        text = json.dumps(out)
        for ip in set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)):
            text = text.replace(ip, alias.get(ip, assets.get(ip, UNKNOWN).split(" ")[0]))
        out = json.loads(text)
    return out


def template_parts(alert, assets=None, baselines=None):
    """(what happened, the rest): the rest holds everything an operator acts on."""
    assets = assets if assets is not None else load_assets()
    tid = _technique_id(alert)
    unknown = unknown_hosts(alert, assets)
    if tid in TECHNIQUES:
        name, steps = TECHNIQUES[tid]
    elif unknown:
        name, steps = "Unclassified anomaly", [
            f"Confirm whether {', '.join(unknown)} is an authorised device; if not, block it at the switch/firewall.",
            "Preserve the capture for investigation."]
    else:   # only known hosts, no technique: a slowdown of the network or a host is as likely as an attack
        name, steps = "Unclassified anomaly", [
            "Check whether other connections slowed down at the same time (a network or host stall).",
            "Ask the control-room operator whether the HMI showed delays or missing values.",
            "If it was not a stall, check the ARP tables of these hosts for an unexpected relay.",
            "Preserve the capture for investigation."]
    if not unknown:                               # every host is known: no blocking advice
        steps = [s if not re.search(r"\bblock|\bisolate", s, re.I) else
                 "Agree any change to a controller or the network with the control-room operator."
                 for s in steps]
    urgency = {"critical": "immediate", "high": "prompt", "medium": "soon", "low": "routine"}[alert["severity"]]
    ev = alert.get("evidence", {})
    fc = ev.get("function_code", "Modbus")
    src, dst = alert["src_ip"], alert["dst_ip"]
    lines, outside, inside = [], 0, 0
    for k, v in (ev.get("top_deviating_features") or {}).items():
        if baselines and k in baselines:
            b = baselines[k]
            where = assess(v, b)
            if where == "within normal":
                inside += 1
                continue
            outside += 1
            lines.append(f"   {LABELS.get(k, k)} = {v} ({where}; median {b['normal_median']}, 98th pct {b['normal_p98']})")
    if baselines and "_scope" in baselines and lines:
        lines.append(f"   (normal range from {baselines['_scope']})")
    values = ("Observed values:\n" + "\n".join(lines) + "\n") if lines else ""
    findings = [r["finding"] for r in ev.get("rules", [])]
    # judged on the evidence, not on severity
    if findings:
        fa = f"unlikely: {'; '.join(findings)}"
    elif not lines and not inside:
        fa = "cannot tell from the evidence"
    elif not outside:
        fa = "possible: every value is within its normal range"
    elif not unknown and tid is None:
        fa = "cannot rule out: all hosts are known, so a slowdown of the network or a host fits as well as an attack"
    else:
        fa = "unlikely"
    steps_txt = "\n".join(f"   {i+1}. {s}" for i, s in enumerate(steps))
    role = lambda ip: assets.get(ip, "unknown host, not in the asset inventory")
    kind = f"consistent with {tid} {name}" if tid else "not matched to a known attack technique"
    what = (f"unusual Modbus traffic from {src} ({role(src)}) to {dst} ({role(dst)}), {fc}, {kind}. "
            f"Seen by {len(alert['models'])} detector(s) over "
            f"{max(0, alert['last_seen'] - alert['first_seen']):.1f} s"
            + (f"; {'; '.join(findings)}." if findings else "."))
    rest = f"{values}False alarm: {fa}.\nUrgency: {urgency}.\nWhat to do now:\n{steps_txt}"
    return what, rest


def template(alert, assets=None, baselines=None):
    what, rest = template_parts(alert, assets, baselines)
    return f"What happened: {what}\n{rest}"


def _ollama(payload, model, url, timeout):
    body = json.dumps({"model": model, "stream": False,
                       "options": {"temperature": 0.2, "num_predict": 160},
                       "prompt": PROMPT.format(alert=json.dumps(payload, indent=1))}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())["response"].strip()


def build_explanation(alert, use_llm=False, model=None, url=None, timeout=60,
                      baselines=None, assets=None):
    """Return {text, technique, source, latency_s, local, slm_rejected}.
    source: 'slm' = model summary + template for the rest, 'template' = all template."""
    model = model or os.getenv("OLLAMA_MODEL", "llama3.2")
    url = url or os.getenv("OLLAMA_URL", "http://localhost:11434/api/generate")
    local = is_local(url)
    assets = assets if assets is not None else load_assets()
    t0 = time.time()
    what, rest = template_parts(alert, assets=assets, baselines=baselines)
    source, rejected = "template", None
    if use_llm:
        try:
            payload = prepare(alert, local=local, assets=assets, baselines=baselines)
            summary = _clean_summary(_ollama(payload, model, url, timeout))
            rejected = check_summary(summary, alert, baselines) if local else (
                contradiction(summary, alert, baselines)
                or ("gave advice" if ADVICE.search(summary) or FIELDS.search(summary) else None))
            if not summary:
                rejected = "empty answer"
            if rejected is None:
                what, source = summary, "slm"
        except Exception as e:
            rejected = f"model unreachable ({type(e).__name__})"
    return {"text": f"What happened: {what}\n{rest}", "technique": _technique_id(alert), "source": source,
            "latency_s": round(time.time() - t0, 3), "local": local, "slm_rejected": rejected}


def explain(alert, use_llm=True, **kw):
    """Backwards-compatible: return explanation text only."""
    return build_explanation(alert, use_llm=use_llm, **kw)["text"]