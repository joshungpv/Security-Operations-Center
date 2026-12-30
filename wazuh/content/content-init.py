#!/usr/bin/env python3
"""
Khởi tạo nội dung phát hiện cho Wazuh 5.0 (Content Manager của wazuh-indexer):

  1. Bật các integration có sẵn của Wazuh (mặc định tắt) mà lab dùng: suricata, iptables...
  2. Tạo integration tuỳ chỉnh "mini-soc" (decoder + Sigma rule) cho YARA và Fail2Ban,
     rồi promote draft -> test -> custom để Engine dùng ngay.

Script idempotent: chạy lại nhiều lần không tạo trùng.
Chỉ dùng thư viện chuẩn của Python.
"""
import json, os, ssl, sys, time, base64, urllib.request, urllib.error

INDEXER = os.environ.get("INDEXER_URL", "https://wazuh.indexer:9200")
CA = os.environ.get("INDEXER_CA", "/certs/root-ca.pem")
CRED_FILE = os.environ.get("CREDENTIALS_FILE", "/run/secrets/wazuh-credentials")
CONTENT_DIR = os.environ.get("CONTENT_DIR", os.path.dirname(os.path.abspath(__file__)))
ENABLE = [s.strip() for s in os.environ.get("ENABLE_STANDARD_INTEGRATIONS", "suricata,iptables").split(",") if s.strip()]
CM = "/_plugins/_content_manager"
CHANGED = False  # có thay đổi nội dung -> chờ manager đồng bộ trước khi kết thúc


def admin_password():
    for line in open(CRED_FILE):
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1].strip()
    sys.exit("Không tìm thấy WAZUH_INDEXER_ADMIN_PASSWORD trong " + CRED_FILE)


CTX = ssl.create_default_context(cafile=CA)
CTX.check_hostname = False  # chứng chỉ indexer cấp cho "wazuh.indexer"; vẫn kiểm tra CA
AUTH = "Basic " + base64.b64encode(f"admin:{admin_password()}".encode()).decode()


def call(method, path, body=None, ok=(200, 201)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(INDEXER + path, data=data, method=method,
                                 headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        payload = e.read().decode(errors="replace")
        try:
            payload = json.loads(payload)
        except ValueError:
            pass
        if e.code in ok:
            return e.code, payload
        return e.code, payload


def search(index, query, size=200, source=None):
    body = {"size": size, "query": query}
    if source:
        body["_source"] = source
    st, res = call("POST", f"/{index}/_search", body)
    if st != 200:
        return []
    return res.get("hits", {}).get("hits", [])


def wait_ready():
    for i in range(90):
        st, res = call("GET", "/_cluster/health")
        if st == 200 and res.get("status") in ("green", "yellow"):
            hits = search("wazuh-threatintel-integrations", {"term": {"space.name": "standard"}}, size=1)
            if hits:
                return
        print(f"[content-init] chờ indexer + nội dung CTI ({i})...", flush=True)
        time.sleep(10)
    sys.exit("[content-init] indexer chưa sẵn sàng")


# Mẫu log để kiểm tra Engine đã thực sự nạp integration (logtest normalization)
SAMPLES = {
    "suricata": ("/var/log/suricata/eve.json", json.dumps({
        "timestamp": "2026-01-01T00:00:00.000000+0000", "flow_id": 1, "in_iface": "eth0",
        "event_type": "alert", "src_ip": "192.0.2.66", "src_port": 4444, "dest_ip": "192.0.2.20",
        "dest_port": 80, "proto": "TCP", "alert": {"action": "allowed", "gid": 1, "signature_id": 9000010,
        "rev": 1, "signature": "MINI-SOC sample", "category": "Web Application Attack", "severity": 1}})),
}


def engine_decodes(name):
    """True nếu Engine của indexer decode được log mẫu bằng integration `name`."""
    if name not in SAMPLES:
        return True
    loc, ev = SAMPLES[name]
    st, res = call("POST", f"{CM}/logtest/normalization",
                   {"space": "standard", "queue": 49, "location": loc, "event": ev})
    got = (res.get("message", {}) if isinstance(res, dict) else {}).get("output", {}) \
        .get("wazuh", {}).get("integration", {}).get("name")
    return st == 200 and got == name


def detectors_named(name):
    """Detector được lưu dạng nested -> lấy hết rồi lọc theo tên trong Python."""
    hits = search(".opensearch-sap-detectors-config", {"match_all": {}}, size=500,
                  source=["detector.name", "detector.enabled"])
    return [h for h in hits if h["_source"].get("detector", {}).get("name") == name]


def ensure_standard_detector(name):
    """Bật detector chuẩn của integration (nếu integration có rule). Bật integration không
    luôn kéo theo detector khi indexer vừa khởi động, nên kiểm tra và bật trực tiếp."""
    hits = detectors_named(name)
    if not hits:
        return True  # integration không có rule -> không có detector
    for h in hits:
        if h["_source"]["detector"].get("enabled"):
            continue
        st, res = call("GET", f"/_plugins/_security_analytics/detectors/{h['_id']}")
        if st != 200:
            return False
        det = res["detector"]
        det["enabled"] = True
        for k in ("last_update_time", "enabled_time"):  # API trả ISO nhưng nhận epoch -> bỏ đi
            det.pop(k, None)
        st, res = call("PUT", f"/_plugins/_security_analytics/detectors/{h['_id']}", det)
        print(f"[content-init] + bật detector '{name}': {st}")
        if st != 200:
            return False
    return True


def set_enabled(doc_id, value):
    global CHANGED
    CHANGED = True
    for attempt in range(12):
        st, res = call("PUT", f"{CM}/integrations/{doc_id}", {"resource": {"enabled": value}})
        if st == 200:
            return True
        time.sleep(10)
    print(f"[content-init] ! không đổi được trạng thái integration {doc_id}: {st} {res}")
    return False


def enable_standard():
    hits = search("wazuh-threatintel-integrations", {"term": {"space.name": "standard"}},
                  source=["document.id", "document.metadata.title", "document.enabled"])
    by_title = {h["_source"]["document"]["metadata"]["title"]: h["_source"]["document"] for h in hits}
    for name in ENABLE:
        doc = by_title.get(name)
        if not doc:
            print(f"[content-init] ! không có integration chuẩn '{name}'")
            continue
        # Ngay sau khi indexer khởi động, Ruleset Management và lần đồng bộ CTI đầu tiên có thể
        # chưa xong: bật có thể lỗi 500 hoặc bị lần đồng bộ ghi đè. Vì vậy bật rồi kiểm tra
        # bằng logtest, chưa được thì tắt/bật lại.
        for attempt in range(10):
            if doc.get("enabled") and engine_decodes(name):
                time.sleep(20)  # chờ Ruleset Management tạo lại detector sau khi bật
                if ensure_standard_detector(name):
                    print(f"[content-init] = integration '{name}' đã bật, Engine decode được, detector đang chạy")
                    break
                time.sleep(10)
                continue
            print(f"[content-init] ~ bật integration '{name}' (lần {attempt + 1})", flush=True)
            if doc.get("enabled"):
                set_enabled(doc["id"], False)
                time.sleep(5)
            if not set_enabled(doc["id"], True):
                sys.exit(1)
            doc["enabled"] = True
            time.sleep(15)
        else:
            sys.exit(f"[content-init] Engine vẫn chưa nạp integration '{name}'")


def load(name):
    with open(os.path.join(CONTENT_DIR, name)) as f:
        return json.load(f)


def find_in_space(index, field, value, space):
    hits = search(index, {"bool": {"must": [{"term": {field: value}}, {"term": {"space.name": space}}]}}, size=1)
    return hits[0]["_source"]["document"] if hits else None



def _differs(want, have):
    """True nếu một trường có trong file nội dung (want) khác bản đang lưu (have)."""
    if isinstance(want, dict):
        if not isinstance(have, dict):
            return True
        return any(_differs(v, have.get(k)) for k, v in want.items())
    if isinstance(want, list):
        return not isinstance(have, list) or len(want) != len(have) or any(_differs(a, b) for a, b in zip(want, have))
    return want != have


def promote():
    for src in ("draft", "test"):
        st, prev = call("GET", f"{CM}/promote?space={src}")
        if st != 200:
            sys.exit(f"[content-init] lỗi xem trước promote {src}: {st} {prev}")
        st, res = call("POST", f"{CM}/promote", {"space": src, "changes": prev["changes"]})
        print(f"[content-init] promote {src} -> {'test' if src == 'draft' else 'custom'}: {st} {res}")
        if st != 200:
            sys.exit(1)
        time.sleep(3)


def sync_existing(spec, with_decoders):
    """Máy quản lý đã dựng từ bản cũ: thêm decoder/rule mới và cập nhật cái đã đổi (qua space draft rồi
    promote), để chạy lại content-init là nhận nội dung mới mà không phải xoá dữ liệu."""
    global CHANGED
    title = spec["integration"]["metadata"]["title"]
    integ = find_in_space("wazuh-threatintel-integrations", "document.metadata.title", title, "draft")
    if not integ:
        print(f"[content-init] ! không thấy integration '{title}' ở space draft, bỏ qua đồng bộ")
        return False
    changed = 0
    items = ([("decoders", "document.name", d["name"], d) for d in spec.get("decoders", [])] if with_decoders else [])
    items += [("rules", "document.metadata.title", r["metadata"]["title"], r) for r in spec["rules"]]
    for kind, field, key, res in items:
        have = find_in_space(f"wazuh-threatintel-{kind}", field, key, "draft")
        if not have:
            st, out = call("POST", f"{CM}/{kind}", {"integration": integ["id"], "resource": res})
            print(f"[content-init] + {kind[:-1]} mới '{key}': {st}")
        elif _differs(res, have):
            st, out = call("PUT", f"{CM}/{kind}/{have['id']}", {"resource": res})
            print(f"[content-init] ~ cập nhật {kind[:-1]} '{key}': {st}")
        else:
            continue
        if st not in (200, 201):
            sys.exit(f"[content-init] lỗi đồng bộ {kind[:-1]} '{key}': {st} {out}")
        changed += 1
    if changed:
        promote()
        CHANGED = True
    return bool(changed)


def sync_detector_rules(name, rule_titles):
    """Gắn thêm rule mới (space custom) vào detector đã có."""
    hits = detectors_named(name)
    if not hits:
        return
    want = []
    for t in rule_titles:
        doc = find_in_space("wazuh-threatintel-rules", "document.metadata.title", t, "custom")
        if doc:
            want.append(doc["id"])
    st, res = call("GET", f"/_plugins/_security_analytics/detectors/{hits[0]['_id']}")
    if st != 200:
        return
    det = res["detector"]
    inp = det["inputs"][0]["detector_input"]
    have = [r["id"] for r in inp.get("custom_rules", [])]
    if set(want) <= set(have):
        return
    inp["custom_rules"] = [{"id": i} for i in dict.fromkeys(have + want)]
    for k in ("last_update_time", "enabled_time"):
        det.pop(k, None)
    st, res = call("PUT", f"/_plugins/_security_analytics/detectors/{hits[0]['_id']}", det)
    print(f"[content-init] ~ detector '{name}': {len(inp['custom_rules'])} rule ({st})")

def custom_content():
    spec = load("mini-soc.json")
    title = spec["integration"]["metadata"]["title"]

    if find_in_space("wazuh-threatintel-integrations", "document.metadata.title", title, "custom"):
        print(f"[content-init] = integration '{title}' đã ở space custom")
        sync_existing(spec, with_decoders=True)
        ensure_detector(spec)
        sync_detector_rules(f"{title}-custom", [r["metadata"]["title"] for r in spec["rules"]])
        return

    integ = find_in_space("wazuh-threatintel-integrations", "document.metadata.title", title, "draft")
    if integ:
        integ_id = integ["id"]
    else:
        st, res = call("POST", f"{CM}/integrations", {"resource": spec["integration"]})
        if st != 201:
            sys.exit(f"[content-init] lỗi tạo integration: {st} {res}")
        integ_id = res["message"]
    print(f"[content-init] integration '{title}' = {integ_id}")

    root_id = None
    for dec in spec["decoders"]:
        existing = find_in_space("wazuh-threatintel-decoders", "document.name", dec["name"], "draft")
        if existing:
            did = existing["id"]
        else:
            st, res = call("POST", f"{CM}/decoders", {"integration": integ_id, "resource": dec})
            if st != 201:
                sys.exit(f"[content-init] lỗi tạo decoder {dec['name']}: {st} {res}")
            did = res["message"]
        print(f"[content-init] decoder {dec['name']} = {did}")
        if root_id is None:
            root_id = did  # decoder đầu tiên là root decoder của space

    for rule in spec["rules"]:
        rtitle = rule["metadata"]["title"]
        if find_in_space("wazuh-threatintel-rules", "document.metadata.title", rtitle, "draft"):
            print(f"[content-init] = rule '{rtitle}' đã có")
            continue
        st, res = call("POST", f"{CM}/rules", {"integration": integ_id, "resource": rule})
        if st != 201:
            sys.exit(f"[content-init] lỗi tạo rule '{rtitle}': {st} {res}")
        print(f"[content-init] + rule '{rtitle}' = {res['message']}")

    # Policy của space draft: root decoder + integration
    st, res = call("PUT", f"{CM}/policy/draft", {"resource": {
        "metadata": {"title": "mini-soc custom policy", "author": "mini-soc",
                     "description": "Policy cho nội dung tuỳ chỉnh của lab mini-SOC",
                     "documentation": "", "references": []},
        "root_decoder": root_id,
        "enabled": True,
        "index_unclassified_events": False,
        "index_discarded_events": False,
    }})
    print(f"[content-init] policy draft: {st} {res}")

    for src in ("draft", "test"):
        st, prev = call("GET", f"{CM}/promote?space={src}")
        if st != 200:
            sys.exit(f"[content-init] lỗi xem trước promote {src}: {st} {prev}")
        st, res = call("POST", f"{CM}/promote", {"space": src, "changes": prev["changes"]})
        print(f"[content-init] promote {src} -> {'test' if src == 'draft' else 'custom'}: {st} {res}")
        if st != 200:
            sys.exit(1)
        time.sleep(3)

    global CHANGED
    CHANGED = True
    ensure_detector(spec)


def ensure_detector(spec):
    """Rule tuỳ chỉnh cần một detector của Ruleset Management (rule chuẩn đã có detector sẵn)."""
    title = spec["integration"]["metadata"]["title"]
    name = f"{title}-custom"
    if detectors_named(name):
        print(f"[content-init] = detector '{name}' đã có")
        return
    rule_ids = []
    for rule in spec["rules"]:
        doc = find_in_space("wazuh-threatintel-rules", "document.metadata.title", rule["metadata"]["title"], "custom")
        if doc:
            rule_ids.append({"id": doc["id"]})
    body = {
        "type": "detector", "detector_type": title, "name": name, "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"detector_input": {
            "description": "Rule tuỳ chỉnh của lab mini-SOC (YARA, Fail2Ban)",
            "indices": [f"wazuh-events-v5-{spec['integration']['category']}"],
            "custom_rules": rule_ids, "pre_packaged_rules": []}}],
        "triggers": [],
    }
    for attempt in range(12):
        st, res = call("POST", "/_plugins/_security_analytics/detectors", body)
        if st in (200, 201):
            print(f"[content-init] + detector '{name}' ({len(rule_ids)} rule): {res.get('_id')}")
            return
        time.sleep(10)
    sys.exit(f"[content-init] lỗi tạo detector: {st} {res}")


def ensure_user_detector(name, detector_type, index, rule_titles):
    """Tạo một detector tuỳ chỉnh (đọc index sự kiện cho sẵn) gắn các custom rule theo tiêu đề."""
    if detectors_named(name):
        print(f"[content-init] = detector '{name}' đã có")
        return
    rule_ids = []
    for t in rule_titles:
        doc = find_in_space("wazuh-threatintel-rules", "document.metadata.title", t, "custom")
        if doc:
            rule_ids.append({"id": doc["id"]})
    if not rule_ids:
        print(f"[content-init] ! chưa thấy rule custom cho detector '{name}', bỏ qua")
        return
    body = {
        "type": "detector", "detector_type": detector_type, "name": name, "enabled": True,
        "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
        "inputs": [{"detector_input": {
            "description": f"Detector tuỳ chỉnh mini-SOC ({name})",
            "indices": [index],
            "custom_rules": rule_ids, "pre_packaged_rules": []}}],
        "triggers": [],
    }
    for _ in range(12):
        st, res = call("POST", "/_plugins/_security_analytics/detectors", body)
        if st in (200, 201):
            print(f"[content-init] + detector '{name}' ({len(rule_ids)} rule): {res.get('_id')}")
            return
        time.sleep(10)
    sys.exit(f"[content-init] lỗi tạo detector '{name}': {st} {res}")


def extra_content(filename):
    """Luật tuỳ chỉnh gắn vào một integration chuẩn (wazuh-fim, auditd...) bằng một integration cùng tên
    ở space custom + detector riêng, vì detector chuẩn không cho gắn custom rule."""
    spec = load(filename)
    title = spec["integration"]["metadata"]["title"]
    dtype = spec.get("detector_type", title)
    rule_titles = [r["metadata"]["title"] for r in spec["rules"]]

    if find_in_space("wazuh-threatintel-integrations", "document.metadata.title", title, "custom"):
        print(f"[content-init] = integration '{title}' đã ở space custom")
        sync_existing(spec, with_decoders=False)
        ensure_user_detector(spec["detector_name"], dtype, spec["detector_index"], rule_titles)
        sync_detector_rules(spec["detector_name"], rule_titles)
        return

    integ = find_in_space("wazuh-threatintel-integrations", "document.metadata.title", title, "draft")
    if integ:
        integ_id = integ["id"]
    else:
        st, res = call("POST", f"{CM}/integrations", {"resource": spec["integration"]})
        if st != 201:
            sys.exit(f"[content-init] lỗi tạo integration '{title}': {st} {res}")
        integ_id = res["message"]
    print(f"[content-init] integration '{title}' = {integ_id}")

    for rule in spec["rules"]:
        rtitle = rule["metadata"]["title"]
        if find_in_space("wazuh-threatintel-rules", "document.metadata.title", rtitle, "draft") \
                or find_in_space("wazuh-threatintel-rules", "document.metadata.title", rtitle, "custom"):
            print(f"[content-init] = rule '{rtitle}' đã có")
            continue
        st, res = call("POST", f"{CM}/rules", {"integration": integ_id, "resource": rule})
        if st != 201:
            sys.exit(f"[content-init] lỗi tạo rule '{rtitle}': {st} {res}")
        print(f"[content-init] + rule '{rtitle}' = {res['message']}")

    for src in ("draft", "test"):
        st, prev = call("GET", f"{CM}/promote?space={src}")
        if st != 200:
            sys.exit(f"[content-init] lỗi xem trước promote {src}: {st} {prev}")
        st, res = call("POST", f"{CM}/promote", {"space": src, "changes": prev["changes"]})
        print(f"[content-init] promote {src} -> {'test' if src == 'draft' else 'custom'}: {st} {res}")
        if st != 200:
            sys.exit(1)
        time.sleep(3)

    global CHANGED
    CHANGED = True
    ensure_user_detector(spec["detector_name"], dtype, spec["detector_index"], rule_titles)


if __name__ == "__main__":
    wait_ready()
    enable_standard()
    custom_content()
    extra_content("mini-soc-fim.json")      # FIM: authorized_keys, shell rc, cron, sudoers... mức cao
    extra_content("mini-soc-auditd.json")   # auditd (server thật, install-agent.sh --auditd)
    if CHANGED:
        # Manager đồng bộ nội dung từ indexer khoảng 30 giây một lần: chờ để sự kiện đầu tiên
        # của endpoint được decode bằng nội dung mới.
        print("[content-init] chờ manager đồng bộ nội dung mới (60s)...", flush=True)
        time.sleep(60)
    # Bật/tắt integration có thể khiến Ruleset Management tạo lại detector ở trạng thái tắt
    # vài giây sau đó -> kiểm tra lại lần cuối.
    for name in ENABLE:
        ensure_standard_detector(name)
    print("[content-init] xong")
