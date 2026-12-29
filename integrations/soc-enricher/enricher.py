#!/usr/bin/env python3
"""
soc-enricher – làm giàu và chuyển tiếp cảnh báo của Wazuh 5 (mini-SOC lab)

Luồng: wazuh-findings-v5-*  ->  (OTX, VirusTotal, LLM)  ->  index soc-enriched-alerts
                                                       ->  Shuffle webhook  (-> Jira)
                                                       ->  hoặc Jira trực tiếp

Mọi tích hợp đều TUỲ CHỌN: thiếu API key thì bước đó được bỏ qua, service vẫn chạy.
Chỉ dùng thư viện chuẩn của Python.
"""
import base64, hashlib, ipaddress, json, os, ssl, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

E = os.environ.get
INDEXER = E("INDEXER_URL", "https://wazuh.indexer:9200")
CA = E("INDEXER_CA", "/certs/root-ca.pem")
CRED_FILE = E("CREDENTIALS_FILE", "/run/secrets/wazuh-credentials")
STATE = E("STATE_FILE", "/data/state.json")
OUT_INDEX = E("OUTPUT_INDEX", "soc-enriched-alerts")
POLL = int(E("POLL_INTERVAL", "30"))
LEVELS = ["informational", "low", "medium", "high", "critical"]
MIN_LEVEL = E("MIN_LEVEL", "high").lower()
DEDUP_MIN = int(E("DEDUP_WINDOW_MINUTES", "10"))
LOOKBACK_MIN = int(E("INITIAL_LOOKBACK_MINUTES", "15"))

VT_KEY, VT_URL = E("VIRUSTOTAL_API_KEY", ""), E("VIRUSTOTAL_BASE_URL", "https://www.virustotal.com/api/v3")
VT_PER_MIN = int(E("VIRUSTOTAL_RATE_PER_MIN", "4"))
OTX_KEY, OTX_URL = E("OTX_API_KEY", ""), E("OTX_BASE_URL", "https://otx.alienvault.com/api/v1")
OTX_PRIVATE = E("OTX_CHECK_PRIVATE_IPS", "false").lower() == "true"
LLM_PROVIDER = E("LLM_PROVIDER", "").lower()          # openai | anthropic | (trống = tắt)
LLM_KEY, LLM_URL, LLM_MODEL = E("LLM_API_KEY", ""), E("LLM_BASE_URL", ""), E("LLM_MODEL", "")
LLM_LANG = E("LLM_LANGUAGE", "Vietnamese")
SHUFFLE_URL = E("SHUFFLE_WEBHOOK_URL", "")
SHUFFLE_VERIFY = E("SHUFFLE_VERIFY_TLS", "false").lower() == "true"
JIRA_URL, JIRA_EMAIL, JIRA_TOKEN = E("JIRA_URL", "").rstrip("/"), E("JIRA_EMAIL", ""), E("JIRA_API_TOKEN", "")
JIRA_PROJECT, JIRA_TYPE = E("JIRA_PROJECT_KEY", ""), E("JIRA_ISSUE_TYPE", "Task")
JIRA_DIRECT = E("JIRA_DIRECT", "false").lower() == "true"


def log(*a):
    print(f"[soc-enricher {datetime.now().strftime('%H:%M:%S')}]", *a, flush=True)


def admin_password():
    for line in open(CRED_FILE):
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1].strip()
    sys.exit("thiếu WAZUH_INDEXER_ADMIN_PASSWORD")


IDX_CTX = ssl.create_default_context(cafile=CA)
IDX_CTX.check_hostname = False
IDX_AUTH = "Basic " + base64.b64encode(f"admin:{admin_password()}".encode()).decode()
EXT_CTX = ssl.create_default_context()
INSECURE_CTX = ssl._create_unverified_context()


def http(method, url, body=None, headers=None, ctx=EXT_CTX, timeout=30):
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    h = {"Content-Type": "application/json", "User-Agent": "mini-soc-enricher/1.0"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw.decode(errors="replace")[:500]}
    except Exception as e:  # mạng lỗi, timeout...
        return 0, {"error": str(e)}


def idx(method, path, body=None):
    return http(method, INDEXER + path, body, {"Authorization": IDX_AUTH}, ctx=IDX_CTX)


# ───────────────────────── Threat intel ─────────────────────────
_cache = {}
_vt_calls = []


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def otx_ip(ip):
    if not OTX_KEY or not ip or (not is_public(ip) and not OTX_PRIVATE):
        return None
    key = ("otx", ip)
    if key not in _cache:
        st, res = http("GET", f"{OTX_URL}/indicators/IPv4/{urllib.parse.quote(ip)}/general",
                       headers={"X-OTX-API-KEY": OTX_KEY})
        if st == 200:
            pulses = res.get("pulse_info", {}).get("count", 0)
            _cache[key] = {"pulses": pulses, "reputation": res.get("reputation"),
                           "country": res.get("country_name"), "malicious": pulses > 0}
        else:
            _cache[key] = {"error": f"HTTP {st}"}
    return _cache[key]


def vt_hash(sha256):
    if not VT_KEY or not sha256:
        return None
    key = ("vt", sha256)
    if key in _cache:
        return _cache[key]
    now = time.time()
    while len(_vt_calls) >= VT_PER_MIN and now - _vt_calls[0] < 60:  # giới hạn Public API
        time.sleep(61 - (now - _vt_calls[0]))
        now = time.time()
        _vt_calls[:] = [t for t in _vt_calls if now - t < 60]
    _vt_calls.append(time.time())
    st, res = http("GET", f"{VT_URL}/files/{sha256}", headers={"x-apikey": VT_KEY})
    if st == 200:
        a = res.get("data", {}).get("attributes", {})
        stats = a.get("last_analysis_stats", {})
        _cache[key] = {"malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                       "undetected": stats.get("undetected", 0), "name": a.get("meaningful_name"),
                       "link": f"https://www.virustotal.com/gui/file/{sha256}"}
    elif st == 404:
        _cache[key] = {"found": False}
    else:
        _cache[key] = {"error": f"HTTP {st}"}
    return _cache[key]


# ───────────────────────── LLM ─────────────────────────
def llm_summary(alert):
    if not (LLM_PROVIDER and LLM_KEY and LLM_MODEL):
        return None
    facts = {k: alert.get(k) for k in ("rule", "level", "mitre", "agent", "source_ip", "file", "threat_intel")}
    facts["event"] = (alert.get("event_original") or "")[:1500]
    prompt = (f"You are a SOC analyst. Answer in {LLM_LANG}, under 120 words, as 3 short bullets: "
              "what happened, how severe and why, the first two response steps. Alert JSON:\n"
              + json.dumps(facts, ensure_ascii=False))
    if LLM_PROVIDER == "anthropic":
        url = (LLM_URL or "https://api.anthropic.com/v1").rstrip("/") + "/messages"
        st, res = http("POST", url, {"model": LLM_MODEL, "max_tokens": 400,
                                     "messages": [{"role": "user", "content": prompt}]},
                       {"x-api-key": LLM_KEY, "anthropic-version": "2023-06-01"}, timeout=60)
        if st == 200:
            return "".join(b.get("text", "") for b in res.get("content", []))
    else:  # chuẩn OpenAI Chat Completions: OpenAI, Ollama, LM Studio, vLLM, OpenRouter...
        url = (LLM_URL or "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
        st, res = http("POST", url, {"model": LLM_MODEL, "max_tokens": 400,
                                     "messages": [{"role": "user", "content": prompt}]},
                       {"Authorization": f"Bearer {LLM_KEY}"}, timeout=60)
        if st == 200:
            return res["choices"][0]["message"]["content"]
    log(f"LLM lỗi HTTP {st}: {str(res)[:200]}")
    return None


# ───────────────────────── Đầu ra ─────────────────────────
def to_shuffle(alert):
    if not SHUFFLE_URL:
        return None
    st, res = http("POST", SHUFFLE_URL, alert, ctx=EXT_CTX if SHUFFLE_VERIFY else INSECURE_CTX)
    return {"status": st}


def to_jira(alert):
    if not (JIRA_DIRECT and JIRA_URL and JIRA_EMAIL and JIRA_TOKEN and JIRA_PROJECT):
        return None
    auth = base64.b64encode(f"{JIRA_EMAIL}:{JIRA_TOKEN}".encode()).decode()
    text = alert["description"]
    body = {"fields": {
        "project": {"key": JIRA_PROJECT},
        "issuetype": {"name": JIRA_TYPE},
        "summary": f"[{alert['level'].upper()}] {alert['rule']}"[:250],
        "labels": ["wazuh", "mini-soc", alert["level"]],
        "description": {"type": "doc", "version": 1, "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line or " "}]}
            for line in text.splitlines()]},
    }}
    st, res = http("POST", f"{JIRA_URL}/rest/api/3/issue", body, {"Authorization": f"Basic {auth}"})
    return {"status": st, "key": res.get("key")}


# ───────────────────────── Xử lý finding ─────────────────────────
def g(d, path, default=None):
    for p in path.split("."):
        if not isinstance(d, dict):
            return default
        d = d.get(p)
    return default if d is None else d


def build(hit):
    s = hit["_source"]
    rule = g(s, "wazuh.rule", {})
    alert = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "finding_id": hit["_id"], "finding_index": hit["_index"],
        "finding_time": s.get("@timestamp"),
        "rule": rule.get("title"), "rule_id": rule.get("id"), "level": rule.get("level", "medium"),
        "mitre": {"tactic": g(rule, "mitre.tactic.name", []), "technique": g(rule, "mitre.technique.id", [])},
        "integration": g(s, "wazuh.integration.name"),
        "agent": g(s, "wazuh.agent.name"), "agent_id": g(s, "wazuh.agent.id"),
        "source_ip": g(s, "source.ip"), "destination_ip": g(s, "destination.ip"),
        "file": {"path": g(s, "file.path"), "sha256": g(s, "file.hash.sha256")},
        "event_original": g(s, "event.original"),
    }
    ti = {}
    o = otx_ip(alert["source_ip"])
    if o:
        ti["otx"] = o
    v = vt_hash(alert["file"]["sha256"])
    if v:
        ti["virustotal"] = v
    alert["threat_intel"] = ti
    alert["llm_summary"] = llm_summary(alert)
    lines = [f"Rule: {alert['rule']} (level {alert['level']})",
             f"Agent: {alert['agent']} | Integration: {alert['integration']}",
             f"MITRE: {', '.join(alert['mitre']['technique']) or '-'} {', '.join(alert['mitre']['tactic'])}"]
    if alert["source_ip"]:
        lines.append(f"Source IP: {alert['source_ip']}")
    if alert["file"]["path"]:
        lines.append(f"File: {alert['file']['path']} sha256={alert['file']['sha256']}")
    if ti:
        lines.append("Threat intel: " + json.dumps(ti, ensure_ascii=False))
    if alert["llm_summary"]:
        lines += ["", "LLM:", alert["llm_summary"]]
    lines += ["", "Event: " + (alert["event_original"] or "")[:1000]]
    alert["description"] = "\n".join(lines)
    return alert


def load_state():
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        start = (datetime.now(timezone.utc) - timedelta(minutes=LOOKBACK_MIN)).isoformat()
        return {"since": start, "seen": {}}


def save_state(st):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    tmp = STATE + ".tmp"
    json.dump(st, open(tmp, "w"))
    os.replace(tmp, STATE)


def main():
    levels = LEVELS[LEVELS.index(MIN_LEVEL):] if MIN_LEVEL in LEVELS else ["high", "critical"]
    log(f"bắt đầu: level>={levels[0]}, VT={'on' if VT_KEY else 'off'}, OTX={'on' if OTX_KEY else 'off'}, "
        f"LLM={'on' if (LLM_PROVIDER and LLM_KEY and LLM_MODEL) else 'off'}, "
        f"Shuffle={'on' if SHUFFLE_URL else 'off'}, Jira={'on' if JIRA_DIRECT else 'off'}")
    state = load_state()
    while True:
        q = {"size": 100, "sort": [{"@timestamp": "asc"}],
             "query": {"bool": {"filter": [
                 {"range": {"@timestamp": {"gt": state["since"]}}},
                 {"terms": {"wazuh.rule.level": levels}}]}}}
        st, res = idx("POST", "/wazuh-findings-v5-*/_search", q)
        hits = res.get("hits", {}).get("hits", []) if st == 200 else []
        if st != 200:
            log(f"đọc findings lỗi: {st} {str(res)[:200]}")
        now = time.time()
        state["seen"] = {k: t for k, t in state["seen"].items() if now - t < DEDUP_MIN * 60}
        for hit in hits:
            s = hit["_source"]
            state["since"] = s.get("@timestamp", state["since"])
            dkey = hashlib.sha1(json.dumps([g(s, "wazuh.rule.id"), g(s, "wazuh.agent.id"), g(s, "source.ip"),
                                            g(s, "file.hash.sha256")]).encode()).hexdigest()
            if dkey in state["seen"]:
                continue
            state["seen"][dkey] = now
            alert = build(hit)
            alert["shuffle"] = to_shuffle(alert)
            alert["jira"] = to_jira(alert)
            ist, ires = idx("POST", f"/{OUT_INDEX}/_doc", alert)
            log(f"{alert['level']:8} {alert['rule']} | agent={alert['agent']} ip={alert['source_ip']} "
                f"ti={list(alert['threat_intel'])} llm={'yes' if alert['llm_summary'] else 'no'} "
                f"shuffle={alert['shuffle']} jira={alert['jira']} index={ist}")
        save_state(state)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
