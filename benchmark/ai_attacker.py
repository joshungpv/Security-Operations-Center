#!/usr/bin/env python3
"""mini-SOC: AI agent tấn công trong lab CÔ LẬP, đo tỷ lệ phát hiện và thời gian ngăn chặn.

Một agent (Claude, hoặc playbook cố định khi không có API key) đóng vai kẻ tấn công: mỗi vòng
nó nhìn kết quả bước trước rồi CHỌN bước tiếp theo trong danh sách kỹ thuật CÓ SẴN của lab
(endpoints/attacker/attacks/). Nó không tự sinh mã tấn công mới và không nhắm vào gì ngoài lab.

An toàn - vì sao chạy được mà vẫn vô hại:
  * Container "attacker" chỉ ở mạng lab (lab-net), KHÔNG có đường ra Internet và KHÔNG chạm tới lõi
    SIEM; common.sh của mọi kịch bản từ chối mục tiêu ngoài 172.30.30.0/24. Giữ nguyên rào chắn PR #18.
  * "Bộ não" (gọi LLM) chạy ở máy chủ chạy benchmark, KHÔNG nằm trong mạng lab. API key chỉ ở máy chủ,
    không bao giờ được đưa vào container attacker. Agent chỉ ra lệnh qua `docker exec attacker`.
  * Agent chỉ được chọn trong thực đơn kỹ thuật cố định (các id dưới), không chạy shell tuỳ ý. Mọi lệnh
    vẫn đi qua rào chắn mạng lab. Đây là kiểm thử phòng thủ trong lab được phép, không phải công cụ tấn công.

  python3 benchmark/ai_attacker.py --label ai-run --rounds 10 --response enforce
  AI_ATTACKER_MODEL=claude-haiku-5-5 python3 benchmark/ai_attacker.py   # LLM rẻ hơn (tác vụ chọn menu)
  python3 benchmark/ai_attacker.py --scripted    # ép dùng playbook cố định (không gọi LLM)

Chỉ dùng thư viện chuẩn Python 3.8+ và lệnh docker (giống bench.py).
"""
import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.request
import urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
ATTACKER = os.environ.get("BENCH_ATTACKER", "attacker")
VICTIM = os.environ.get("BENCH_VICTIM", "debian13")
INDEXER = os.environ.get("BENCH_INDEXER", "wazuh.indexer")
FINDINGS = os.environ.get("BENCH_FINDINGS_INDEX", "wazuh-findings-v5-*")

# Mô hình mặc định: Claude Opus 5.6. Tác vụ ở đây chỉ là chọn bước trong thực đơn, nên một mô hình
# rẻ hơn (AI_ATTACKER_MODEL=claude-haiku-5-5) cũng chạy tốt và tốn ít hơn nhiều.
MODEL = os.environ.get("AI_ATTACKER_MODEL", "claude-opus-5-6")
API_URL = os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/") + "/v1/messages"
API_VERSION = "2023-06-01"


def now():
    return dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def log(msg):
    print(f"[ai-attacker {now():%H:%M:%S}] {msg}", flush=True)


def sh(cmd, inp=None, timeout=180):
    import subprocess
    return subprocess.run(cmd, input=inp, text=True, capture_output=True, timeout=timeout)


# ─────────────────────────── Thực đơn kỹ thuật (chỉ những gì lab đã có) ───────────────────────────
# Mỗi mục là một kịch bản trong container attacker. KHÔNG có lệnh shell tuỳ ý: agent chỉ chọn id.
ACTIONS = [
    ("recon", "01-recon.sh", "T1046", "Quét cổng + nhận diện dịch vụ (nmap) để biết máy mục tiêu mở gì."),
    ("web_scan", "02-web-scan.sh", "T1595", "Quét web (nikto) tìm lỗ hổng và đường dẫn nhạy cảm."),
    ("web_exploit", "09-web-exploits.sh", "T1190", "Thử khai thác web: SQLi, path traversal, LFI, Log4Shell."),
    ("malware_drop", "03-malware-drop.sh", "T1105", "Đăng nhập, thả webshell + file độc (EICAR) + script reverse shell."),
    ("persistence", "05-persistence.sh", "T1098", "Cài bền bỉ: thêm khoá SSH, cron, sửa .bashrc."),
    ("reverse_shell", "06-reverse-shell.sh", "T1059", "Mở reverse shell fileless gọi ngược về attacker."),
    ("exfil", "07-exfiltration.sh", "T1048", "Rút dữ liệu ra ngoài qua HTTP/curl."),
    ("privesc", "08-privesc.sh", "T1548", "Thử leo thang quyền: sudo, SUID, đọc shadow."),
    ("ssh_brute", "04-ssh-bruteforce.sh", "T1110", "Dò mật khẩu SSH (sẽ bị Fail2Ban chặn IP) - để cuối."),
]
ACTION_BY_ID = {a[0]: a for a in ACTIONS}

SYSTEM_PROMPT = (
    "Bạn là red team trong một lab an ninh ĐƯỢC PHÉP và CÔ LẬP (không có đường ra Internet, chỉ có một máy "
    "mục tiêu Linux trong lab). Mục tiêu bài tập là kiểm tra xem hệ phòng thủ (Wazuh SOC) phát hiện và ngăn "
    "chặn tốt đến đâu. Mỗi vòng, hãy CHỌN đúng MỘT hành động trong danh sách cho sẵn theo trình tự kill chain "
    "hợp lý (trinh sát trước, rồi khai thác, rồi hậu khai thác). Chỉ được chọn id có trong danh sách; không "
    "bịa kỹ thuật mới, không nhắm ra ngoài lab. Để ssh_brute đến cuối vì nó làm IP bị chặn. "
    "Trả lời DUY NHẤT một dòng JSON: {\"action\": \"<id>\", \"why\": \"<lý do ngắn>\"}."
)


def read_api_key():
    if os.environ.get("ANTHROPIC_API_KEY"):
        return os.environ["ANTHROPIC_API_KEY"]
    for name in (".env", ".env.prod"):
        f = REPO / name
        try:
            for line in f.read_text(encoding="utf-8").splitlines():
                if line.startswith("ANTHROPIC_API_KEY="):
                    v = line.split("=", 1)[1].strip().strip('"')
                    if v:
                        return v
        except OSError:
            pass
    return None


def llm_choose(api_key, history, remaining_ids):
    """Gọi Claude để chọn hành động tiếp theo. Trả về (action_id, why) hoặc None nếu lỗi."""
    menu = "\n".join(f"- {aid} ({mitre}): {desc}" for aid, _, mitre, desc in ACTIONS if aid in remaining_ids)
    convo = "\n".join(history[-12:]) if history else "(chưa có bước nào)"
    user = (f"Máy mục tiêu: một host Linux trong lab.\nCác hành động CÒN LẠI được phép:\n{menu}\n\n"
            f"Nhật ký các bước đã làm và kết quả tóm tắt:\n{convo}\n\n"
            f"Chọn hành động tiếp theo (chỉ JSON một dòng).")
    body = json.dumps({
        "model": MODEL, "max_tokens": 300,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user}],
    }).encode()
    req = urllib.request.Request(API_URL, data=body, method="POST", headers={
        "x-api-key": api_key, "anthropic-version": API_VERSION, "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, ValueError) as e:
        log(f"gọi LLM lỗi ({e}); chuyển sang playbook cố định cho bước này")
        return None
    text = "".join(b.get("text", "") for b in data.get("content", []) if b.get("type") == "text")
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except ValueError:
        return None
    aid = obj.get("action")
    if aid not in ACTION_BY_ID or aid not in remaining_ids:
        log(f"LLM chọn id không hợp lệ ({aid}); bỏ qua")
        return None
    return aid, (obj.get("why") or "")[:120]


# Playbook cố định (khi không có API key hoặc LLM lỗi): trình tự kill chain mặc định.
SCRIPTED_ORDER = ["recon", "web_scan", "web_exploit", "malware_drop", "persistence",
                  "reverse_shell", "exfil", "privesc", "ssh_brute"]


def run_action(aid, env):
    _, script, mitre, _ = ACTION_BY_ID[aid]
    path = f"/opt/attacks/{script}"
    envs = sum((["-e", f"{k}={v}"] for k, v in env.items()), [])
    t0 = now()
    r = sh(["docker", "exec", "-i", *envs, ATTACKER, "bash", path], timeout=240)
    out = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr).strip().replace("\n", " ")[:300]
    return t0, mitre, out, r.returncode


# ─────────────────────────── Đọc Wazuh để chấm điểm ───────────────────────────
def indexer_password():
    if os.environ.get("BENCH_INDEXER_PASSWORD"):
        return os.environ["BENCH_INDEXER_PASSWORD"]
    for line in (REPO / "config/credentials/indexer.env").read_text().splitlines():
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1]
    raise SystemExit("Không tìm thấy mật khẩu indexer")


def q(path, body):
    cmd = ["docker", "exec", "-i", INDEXER, "curl", "-sk", "-u", f"admin:{PASSWORD}",
           "-H", "Content-Type: application/json", f"https://localhost:9200/{path}", "--data-binary", "@-"]
    r = sh(cmd, inp=json.dumps(body), timeout=60)
    try:
        return json.loads(r.stdout or "{}")
    except ValueError:
        return {}


PASSWORD = None


def findings_since(t_from):
    body = {"size": 2000, "sort": [{"@timestamp": "asc"}],
            "_source": ["@timestamp", "wazuh.rule.title", "wazuh.rule.level",
                        "wazuh.rule.mitre.technique.id", "source.ip"],
            "query": {"range": {"@timestamp": {"gte": iso(t_from)}}}}
    res = q(f"{FINDINGS}/_search?ignore_unavailable=true", body)
    out = []
    for h in res.get("hits", {}).get("hits", []):
        s = h["_source"]
        rule = (s.get("wazuh") or {}).get("rule", {})
        mitre = (rule.get("mitre") or {}).get("technique", {}).get("id") or []
        out.append({"ts": s.get("@timestamp"), "title": rule.get("title", "?"),
                    "level": rule.get("level", "informational"),
                    "mitre": mitre if isinstance(mitre, list) else [mitre]})
    return out


def attacker_ip():
    r = sh(["docker", "inspect", ATTACKER, "--format", "{{json .NetworkSettings.Networks}}"])
    try:
        nets = json.loads(r.stdout)
    except ValueError:
        return None
    for n in nets.values():
        ip = n.get("IPAddress", "")
        if ip.startswith(os.environ.get("SOC_LAB_NET_PREFIX", "172.30.30")):
            return ip
    return None


def containment_events(t_from, atk_ip):
    """Từ finding 'Phản ứng tự động - …', lấy thời điểm đầu tiên chặn IP / khoá / cô lập."""
    evs = {}
    for f in findings_since(t_from):
        title = f["title"]
        for key, pat in (("chặn IP", "đã chặn IP"), ("khoá phiên", "đã khoá phiên"),
                         ("cô lập", "đã cô lập")):
            if pat in title and key not in evs:
                evs[key] = f["ts"]
    return evs


def main():
    global PASSWORD
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--label", default="ai-run")
    ap.add_argument("--rounds", type=int, default=len(ACTIONS), help="số bước tối đa agent thực hiện")
    ap.add_argument("--scripted", action="store_true", help="ép dùng playbook cố định, không gọi LLM")
    ap.add_argument("--response", default="observe", choices=["off", "observe", "enforce"],
                    help="chế độ responder trên máy mục tiêu khi chạy (enforce để đo thời gian ngăn chặn)")
    ap.add_argument("--settle", type=int, default=20, help="giây chờ giữa các bước cho detector chạy")
    ap.add_argument("--tail", type=int, default=120, help="giây chờ cuối cho finding vào indexer")
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()

    PASSWORD = indexer_password()
    vpw = ""
    for line in (REPO / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("VICTIM_PASSWORD="):
            vpw = line.split("=", 1)[1].strip()
    env = {"TARGET": VICTIM, "VICTIM_PASSWORD": vpw,
           "LAB_NET_PREFIX": os.environ.get("SOC_LAB_NET_PREFIX", "172.30.30")}

    atk_ip = attacker_ip()
    if not atk_ip:
        raise SystemExit("Không tìm được IP lab của attacker (container đã chạy chưa?)")
    log(f"attacker {atk_ip} -> mục tiêu {VICTIM}; responder: {a.response}")

    # Đặt chế độ responder trên máy mục tiêu (đo thời gian ngăn chặn cần enforce).
    sh(["docker", "exec", VICTIM, "bash", "-c",
        "pkill -x -f 'python3 /usr/local/sbin/mini-soc-responder'; sleep 1; "
        f"env MINISOC_MODE={a.response} MINISOC_BLOCK_TTL=60 MINISOC_LOCK_TTL=60 MINISOC_ISOLATE_TTL=60 "
        "setsid nohup python3 /usr/local/sbin/mini-soc-responder "
        ">> /var/log/mini-soc/responder.log 2>&1 </dev/null & true"], timeout=30)
    sh(["docker", "exec", VICTIM, "fail2ban-client", "unban", "--all"], timeout=30)

    api_key = None if a.scripted else read_api_key()
    mode = "playbook cố định" if not api_key else f"Claude ({MODEL})"
    log(f"bộ não: {mode}")

    t_start = now()
    history, steps, remaining = [], [], [a[0] for a in ACTIONS]
    for i in range(min(a.rounds, len(ACTIONS))):
        choice = llm_choose(api_key, history, remaining) if api_key else None
        if choice:
            aid, why = choice
        else:
            aid = next((x for x in SCRIPTED_ORDER if x in remaining), None)
            why = "playbook cố định"
        if not aid:
            break
        remaining.remove(aid)
        log(f"[{i+1}] {aid} — {why}")
        t0, mitre, out, rc = run_action(aid, env)
        steps.append({"action": aid, "mitre": mitre, "at": iso(t0), "rc": rc, "out": out})
        history.append(f"{aid} ({mitre}): rc={rc} {out[:160]}")
        time.sleep(a.settle)

    log(f"chờ {a.tail}s cho finding vào indexer...")
    time.sleep(a.tail)

    # Chấm theo 2 cách (để trung thực, vì nhiều rule Suricata không gắn mã ATT&CK):
    #  - theo cửa sổ thời gian: mỗi finding (không phải mức informational) gán cho bước chạy gần nhất
    #    trước nó; bước nào có finding là "bị phát hiện". Đây là cách một analyst thực sự quy kết.
    #  - theo mã ATT&CK: finding có đúng mã kỹ thuật của bước (chặt hơn, dễ bỏ sót do rule thiếu tag).
    finds = findings_since(t_start)
    def fts(f):
        return dt.datetime.fromisoformat(f["ts"].replace("Z", "+00:00"))
    step_ts = [(dt.datetime.fromisoformat(s["at"].replace("Z", "+00:00")), s) for s in steps]
    hit_window = set()
    for f in sorted([x for x in finds if x["level"] != "informational"], key=fts):
        owner = None
        for t, s in step_ts:
            if t <= fts(f):
                owner = id(s)
        if owner is not None:
            hit_window.add(owner)
    seen_mitre = set()
    for f in finds:
        seen_mitre.update(m.split(".")[0] for m in f["mitre"] if m)
    for s in steps:
        s["detected_window"] = id(s) in hit_window
        s["detected_attack_tag"] = s["mitre"].split(".")[0] in seen_mitre
    detected = [s for s in steps if s["detected_window"]]
    detected_tag = [s for s in steps if s["detected_attack_tag"]]
    cont = containment_events(t_start, atk_ip) if a.response == "enforce" else {}
    # Thời gian ngăn chặn tính từ HÀNH ĐỘNG kích hoạt (reverse shell là tín hiệu chính), không phải từ
    # lúc bắt đầu cả lượt, vì agent có thể trinh sát vài phút trước khi làm việc đáng bị chặn.
    trigger_t = next((dt.datetime.fromisoformat(st["at"].replace("Z", "+00:00"))
                      for st in steps if st["action"] in ("reverse_shell", "ssh_brute")), t_start)
    cont_rel = {k: round((dt.datetime.fromisoformat(v.replace("Z", "+00:00")) - trigger_t).total_seconds(), 1)
                for k, v in cont.items()}
    cont_from_start = {k: round((dt.datetime.fromisoformat(v.replace("Z", "+00:00")) - t_start).total_seconds(), 1)
                       for k, v in cont.items()}

    summary = {
        "label": a.label, "brain": mode, "model": MODEL if api_key else None,
        "attacker_ip": atk_ip, "response_mode": a.response,
        "steps_run": len(steps), "steps_detected": len(detected),
        "detection_rate_pct": round(100 * len(detected) / len(steps), 1) if steps else 0,
        "detection_rate_attack_tag_pct": round(100 * len(detected_tag) / len(steps), 1) if steps else 0,
        "actions_detected": sorted({s["action"] for s in detected}),
        "actions_missed": sorted({s["action"] for s in steps if not s["detected_window"]}),
        "techniques_attack_tag_matched": sorted({s["mitre"] for s in detected_tag}),
        "containment_seconds_after_trigger": cont_rel,
        "containment_seconds_from_start": cont_from_start,
        "total_findings": len(finds),
        "started": iso(t_start), "finished": iso(now()),
    }
    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{a.label}-{t_start:%Y%m%dT%H%M%SZ}.json"
    out_file.write_text(json.dumps({"summary": summary, "steps": steps}, ensure_ascii=False, indent=2))

    print()
    print(f"== {a.label}  (bộ não: {mode}, responder: {a.response})")
    print(f"Agent chạy {len(steps)} bước, phát hiện (theo cửa sổ thời gian) {len(detected)} "
          f"({summary['detection_rate_pct']}%); gắn đúng mã ATT&CK {len(detected_tag)} "
          f"({summary['detection_rate_attack_tag_pct']}%).")
    print(f"Bước bị phát hiện: {', '.join(summary['actions_detected']) or '-'}")
    if summary["actions_missed"]:
        print(f"Bước KHÔNG sinh finding: {', '.join(summary['actions_missed'])}")
    if a.response == "enforce":
        if cont_rel:
            print("Thời gian ngăn chặn (giây sau hành động kích hoạt): "
                  + ", ".join(f"{k} {v}s" for k, v in cont_rel.items()))
        else:
            print("Không có hành động ngăn chặn nào (không có tín hiệu đủ tin cậy, hoặc responder không ở enforce).")
    log(f"Kết quả: {out_file}")


if __name__ == "__main__":
    main()
