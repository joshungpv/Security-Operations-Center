#!/usr/bin/env python3
"""Kiểm thử thông báo Telegram / email của soc-enricher bằng dịch vụ giả lập (không cần Docker, không cần
token thật). Chạy:  python3 tests/test-notify.py
Kiểm tra: chỉ finding từ NOTIFY_MIN_LEVEL trở lên mới được gửi; mặc định (không cấu hình) không gửi gì;
vượt NOTIFY_MAX_PER_HOUR thì gom lại thành một tin tổng hợp; --test-notify gửi được tin thử."""
import importlib.util, json, os, socket, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
HTTP_PORT, SMTP_PORT = 18080, 12525
fails = 0


def check(name, cond):
    global fails
    print(f"{'PASS' if cond else 'FAIL'}  {name}")
    fails += 0 if cond else 1


def requests():
    return [r for r in json.load(urllib.request.urlopen(f"http://127.0.0.1:{HTTP_PORT}/_requests"))
            if r.get("path") != "/_requests"]


def load_enricher(env):
    for k in [k for k in os.environ if k.startswith(("TELEGRAM_", "SMTP_", "EMAIL_", "NOTIFY_"))]:
        del os.environ[k]
    os.environ.update(env)
    spec = importlib.util.spec_from_file_location("enricher_t", REPO / "integrations/soc-enricher/enricher.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    m.log = lambda *a: None
    return m


def alert(level, rule="Test rule"):
    return {"level": level, "rule": rule, "agent": "web-01", "source_ip": "203.0.113.7",
            "file": {"path": "/var/www/html/uploads/x.php"}, "mitre": {"technique": ["T1505"]},
            "finding_time": "2026-12-30T00:00:00Z", "threat_intel": {}, "llm_summary": None}


cred = tempfile.NamedTemporaryFile("w", delete=False)
cred.write("WAZUH_INDEXER_ADMIN_PASSWORD=x\n")
cred.close()
ca = tempfile.NamedTemporaryFile("w", delete=False)
ca.close()
mock = subprocess.Popen([sys.executable, str(REPO / "tests/mock-services/mock.py")],
                        env={**os.environ, "MOCK_HTTP_PORT": str(HTTP_PORT), "MOCK_SMTP_PORT": str(SMTP_PORT)})
try:
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", SMTP_PORT), 0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    base = {"CREDENTIALS_FILE": cred.name, "INDEXER_CA": "/etc/ssl/certs/ca-certificates.crt"}

    m = load_enricher(base)
    n = m.Notifier()
    check("mặc định (không token/SMTP): không gửi gì", n(alert("critical")) is None and not requests())

    m = load_enricher({**base, "TELEGRAM_BOT_TOKEN": "123:ABC", "TELEGRAM_CHAT_ID": "-1001",
                       "TELEGRAM_API_URL": f"http://127.0.0.1:{HTTP_PORT}/telegram",
                       "SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(SMTP_PORT), "SMTP_SECURITY": "none",
                       "SMTP_USER": "soc@example.com", "SMTP_PASSWORD": "x", "EMAIL_TO": "oncall@example.com,b@example.com",
                       "NOTIFY_MAX_PER_HOUR": "3"})
    n = m.Notifier()
    check("finding high không gửi (mặc định chỉ critical)", n(alert("high")) is None)
    r = n(alert("critical", "YARA - webshell PHP trên web server"))
    reqs = requests()
    tg = [x for x in reqs if "/sendMessage" in x.get("path", "")]
    mails = [x for x in reqs if x.get("method") == "SMTP"]
    check("critical -> Telegram sendMessage đúng chat_id", len(tg) == 1 and tg[0]["body"]["chat_id"] == "-1001"
          and "webshell" in tg[0]["body"]["text"] and r["telegram"]["ok"])
    check("critical -> email tới 2 người nhận, có tiêu đề CRITICAL",
          len(mails) == 1 and len(mails[0]["to"]) == 2 and "CRITICAL" in mails[0]["data"] and r["email"]["status"] == "sent")
    check("token không lộ trong nội dung tin", "123:ABC" not in json.dumps(tg[0]["body"]) and "123:ABC" not in mails[0]["data"])
    for i in range(5):
        n(alert("critical", f"Đợt tấn công {i}"))
    sent = [x for x in requests() if "/sendMessage" in x.get("path", "")]
    check("giới hạn 3 tin/giờ: chỉ 3 tin Telegram, phần còn lại bị gom", len(sent) == 3 and len(n.suppressed) == 3)
    n.sent = []  # giả lập đã qua 1 giờ
    n.flush()
    sent = [x for x in requests() if "/sendMessage" in x.get("path", "")]
    check("hết giờ: gửi 1 tin tổng hợp các cảnh báo bị gom", len(sent) == 4 and "bị gom" in sent[-1]["body"]["text"])

    m = load_enricher({**base, "TELEGRAM_BOT_TOKEN": "123:ABC", "TELEGRAM_CHAT_ID": "-1001",
                       "TELEGRAM_API_URL": f"http://127.0.0.1:{HTTP_PORT}/telegram", "NOTIFY_MIN_LEVEL": "high"})
    check("NOTIFY_MIN_LEVEL=high: finding high được gửi", m.Notifier()(alert("high")) is not None)

    env = {**os.environ, **base, "TELEGRAM_BOT_TOKEN": "123:ABC", "TELEGRAM_CHAT_ID": "-1001",
           "TELEGRAM_API_URL": f"http://127.0.0.1:{HTTP_PORT}/telegram"}
    r = subprocess.run([sys.executable, str(REPO / "integrations/soc-enricher/enricher.py"), "--test-notify"],
                       env=env, capture_output=True, text=True, timeout=30)
    check("enricher.py --test-notify gửi tin thử, thoát 0", r.returncode == 0)
    env_bad = {**env, "TELEGRAM_API_URL": f"http://127.0.0.1:{HTTP_PORT}/khong-co"}
    r = subprocess.run([sys.executable, str(REPO / "integrations/soc-enricher/enricher.py"), "--test-notify"],
                       env=env_bad, capture_output=True, text=True, timeout=30)
    check("--test-notify báo lỗi (thoát khác 0) khi gửi hỏng", r.returncode != 0)
finally:
    mock.terminate()
    os.unlink(cred.name)
    os.unlink(ca.name)
print(f"\n{'OK' if not fails else f'{fails} kiểm tra FAIL'}")
sys.exit(1 if fails else 0)
