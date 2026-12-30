#!/usr/bin/env python3
"""
soc-enricher – làm giàu và chuyển tiếp cảnh báo của Wazuh 5 (mini-SOC lab)

Luồng: wazuh-findings-v5-*  ->  (OTX, VirusTotal, LLM)  ->  index soc-enriched-alerts
                                                       ->  Shuffle webhook  (-> Jira)
                                                       ->  hoặc Jira trực tiếp
                                                       ->  Telegram / email (chỉ mức nghiêm trọng)

Mọi tích hợp đều TUỲ CHỌN: thiếu API key thì bước đó được bỏ qua, service vẫn chạy.
Chỉ dùng thư viện chuẩn của Python.
"""
import base64, hashlib, ipaddress, json, os, smtplib, ssl, sys, time, urllib.error, urllib.parse, urllib.request
from email.message import EmailMessage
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

# Thông báo tới người trực: mặc định TẮT (bật khi điền token / máy chủ SMTP), chỉ mức critical.
NOTIFY_MIN_LEVEL = E("NOTIFY_MIN_LEVEL", "critical").lower()
NOTIFY_MAX_PER_HOUR = int(E("NOTIFY_MAX_PER_HOUR", "20"))
NOTIFY_TITLE = E("NOTIFY_TITLE", "mini-SOC")
DASHBOARD_URL = E("DASHBOARD_URL", "")
TG_TOKEN, TG_CHAT = E("TELEGRAM_BOT_TOKEN", ""), E("TELEGRAM_CHAT_ID", "")
TG_URL = E("TELEGRAM_API_URL", "https://api.telegram.org").rstrip("/")
SMTP_HOST, SMTP_PORT = E("SMTP_HOST", ""), int(E("SMTP_PORT", "587") or 587)
SMTP_USER, SMTP_PASSWORD = E("SMTP_USER", ""), E("SMTP_PASSWORD", "")
SMTP_SECURITY = E("SMTP_SECURITY", "starttls").lower()      # starttls | ssl | none
EMAIL_FROM = E("EMAIL_FROM", "") or SMTP_USER
EMAIL_TO = [a.strip() for a in E("EMAIL_TO", "").split(",") if a.strip()]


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


# ───────────────────────── Thông báo (Telegram / email) ─────────────────────────
def telegram_on():
    return bool(TG_TOKEN and TG_CHAT)


def email_on():
    return bool(SMTP_HOST and EMAIL_TO and EMAIL_FROM)


def notify_text(alert):
    lines = [f"[{NOTIFY_TITLE}] {alert['level'].upper()}: {alert['rule']}",
             f"Máy: {alert.get('agent') or '-'}"]
    if alert.get("source_ip"):
        lines.append(f"IP nguồn: {alert['source_ip']}")
    if alert.get("destination_ip"):
        lines.append(f"IP đích: {alert['destination_ip']}")
    f = alert.get("file") or {}
    if f.get("path"):
        lines.append(f"File: {f['path']}")
    tech = (alert.get("mitre") or {}).get("technique") or []
    if tech:
        lines.append("MITRE: " + ", ".join(tech))
    lines.append(f"Thời điểm: {alert.get('finding_time')}")
    vt = (alert.get("threat_intel") or {}).get("virustotal") or {}
    if vt.get("malicious"):
        lines.append(f"VirusTotal: {vt['malicious']} engine báo độc")
    if alert.get("llm_summary"):
        lines += ["", alert["llm_summary"].strip()[:1200]]
    if DASHBOARD_URL:
        lines += ["", f"Dashboard: {DASHBOARD_URL}"]
    return "\n".join(lines)


def send_telegram(text):
    if not telegram_on():
        return None
    st, res = http("POST", f"{TG_URL}/bot{TG_TOKEN}/sendMessage",
                   {"chat_id": TG_CHAT, "text": text[:4000], "disable_web_page_preview": True})
    if st != 200 or not res.get("ok", False):
        # không in token: res của Telegram không chứa token
        log(f"Telegram lỗi HTTP {st}: {str(res.get('description') or res)[:200]}")
    return {"status": st, "ok": bool(res.get("ok")) if isinstance(res, dict) else False}


def send_email(subject, text):
    if not email_on():
        return None
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject[:200], EMAIL_FROM, ", ".join(EMAIL_TO)
    msg.set_content(text)
    try:
        if SMTP_SECURITY == "ssl":
            srv = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20, context=EXT_CTX)
        else:
            srv = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20)
            if SMTP_SECURITY == "starttls":
                srv.starttls(context=EXT_CTX)
        with srv:
            if SMTP_USER and SMTP_PASSWORD:
                srv.login(SMTP_USER, SMTP_PASSWORD)
            srv.send_message(msg)
        return {"status": "sent", "to": len(EMAIL_TO)}
    except (OSError, smtplib.SMTPException) as e:
        log(f"Email lỗi: {type(e).__name__}: {str(e)[:200]}")
        return {"status": "error", "error": type(e).__name__}


class Notifier:
    """Gửi thông báo cho finding đủ nặng, tối đa NOTIFY_MAX_PER_HOUR tin/giờ. Vượt ngưỡng thì gom lại
    và gửi một tin tổng hợp khi có chỗ, để một đợt tấn công ồn ào không làm ngập điện thoại."""

    def __init__(self):
        self.sent, self.suppressed = [], []

    def due(self, level):
        return (telegram_on() or email_on()) and level in levels_from(NOTIFY_MIN_LEVEL)

    def _room(self):
        now = time.time()
        self.sent = [t for t in self.sent if now - t < 3600]
        return len(self.sent) < NOTIFY_MAX_PER_HOUR

    def _send(self, subject, text):
        self.sent.append(time.time())
        return {"telegram": send_telegram(text), "email": send_email(subject, text)}

    def flush(self):
        if self.suppressed and self._room():
            n, rules = len(self.suppressed), sorted({a["rule"] for a in self.suppressed})
            text = (f"[{NOTIFY_TITLE}] {n} cảnh báo nghiêm trọng khác đã bị gom lại "
                    f"(vượt {NOTIFY_MAX_PER_HOUR} tin/giờ):\n- " + "\n- ".join(r or "?" for r in rules[:15]))
            self.suppressed = []
            self._send(f"[{NOTIFY_TITLE}] {n} cảnh báo bị gom", text)

    def __call__(self, alert):
        if not self.due(alert["level"]):
            return None
        self.flush()
        if not self._room():
            self.suppressed.append(alert)
            return {"suppressed": True}
        return self._send(f"[{NOTIFY_TITLE}] {alert['level'].upper()}: {alert['rule']}"[:200], notify_text(alert))


def levels_from(lvl):
    return LEVELS[LEVELS.index(lvl):] if lvl in LEVELS else ["critical"]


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


def test_notify():
    """python3 enricher.py --test-notify : gửi một tin thử để kiểm tra token/SMTP (không đọc indexer)."""
    if not (telegram_on() or email_on()):
        sys.exit("Chưa cấu hình Telegram (TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID) hay email "
                 "(SMTP_HOST + EMAIL_TO + EMAIL_FROM/SMTP_USER) trong .env")
    alert = {"level": "critical", "rule": "Tin thử từ mini-SOC (không phải tấn công)", "agent": "test",
             "finding_time": datetime.now(timezone.utc).isoformat(), "mitre": {"technique": []}}
    res = Notifier()(alert) if NOTIFY_MIN_LEVEL in LEVELS else None
    log(f"kết quả gửi thử: {res}")
    ok = res and all(v is None or v.get("ok") or v.get("status") == "sent" for v in res.values())
    sys.exit(0 if ok else 1)


def main():
    if "--test-notify" in sys.argv:
        return test_notify()
    levels = levels_from(MIN_LEVEL) if MIN_LEVEL in LEVELS else ["high", "critical"]
    notifier = Notifier()
    # đọc cả các mức chỉ dùng để thông báo (VD NOTIFY_MIN_LEVEL=medium < MIN_LEVEL=high)
    read_levels = sorted(set(levels) | (set(levels_from(NOTIFY_MIN_LEVEL)) if notifier.due("critical") else set()),
                         key=LEVELS.index)
    log(f"bắt đầu: level>={levels[0]}, VT={'on' if VT_KEY else 'off'}, OTX={'on' if OTX_KEY else 'off'}, "
        f"LLM={'on' if (LLM_PROVIDER and LLM_KEY and LLM_MODEL) else 'off'}, "
        f"Shuffle={'on' if SHUFFLE_URL else 'off'}, Jira={'on' if JIRA_DIRECT else 'off'}, "
        f"Telegram={'on' if telegram_on() else 'off'}, Email={'on' if email_on() else 'off'}"
        + (f" (thông báo từ mức {NOTIFY_MIN_LEVEL}, tối đa {NOTIFY_MAX_PER_HOUR}/giờ)"
           if telegram_on() or email_on() else ""))
    state = load_state()
    while True:
        q = {"size": 100, "sort": [{"@timestamp": "asc"}],
             "query": {"bool": {"filter": [
                 {"range": {"@timestamp": {"gt": state["since"]}}},
                 {"terms": {"wazuh.rule.level": read_levels}}]}}}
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
            forward = alert["level"] in levels
            alert["shuffle"] = to_shuffle(alert) if forward else None
            alert["jira"] = to_jira(alert) if forward else None
            alert["notify"] = notifier(alert)
            ist = idx("POST", f"/{OUT_INDEX}/_doc", alert)[0] if forward else None
            log(f"{alert['level']:8} {alert['rule']} | agent={alert['agent']} ip={alert['source_ip']} "
                f"ti={list(alert['threat_intel'])} llm={'yes' if alert['llm_summary'] else 'no'} "
                f"shuffle={alert['shuffle']} jira={alert['jira']} notify={alert['notify']} index={ist}")
        notifier.flush()
        save_state(state)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
