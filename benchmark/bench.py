#!/usr/bin/env python3
"""mini-SOC benchmark: đo khả năng phát hiện của lab theo MITRE ATT&CK.

Chạy một bộ kỹ thuật tấn công cố định (benchmark/techniques/) và một bộ thao tác
bình thường (benchmark/benign/) trong lab Docker, rồi đọc finding của Wazuh để chấm:
  - phát hiện được kỹ thuật nào, mức độ, có gắn đúng mã ATT&CK không
  - thời gian từ lúc hành động tới lúc có finding (độ trễ)
  - báo nhầm khi chỉ có hoạt động bình thường
  - tài nguyên (RAM, CPU, dung lượng index) và số sự kiện

Chỉ dùng thư viện chuẩn của Python 3.8+ và lệnh docker. CHỈ tấn công các container
trong lab; không bao giờ trỏ vào máy thật.

  python3 benchmark/bench.py --label baseline
  python3 benchmark/bench.py --label baseline --fresh       # đo cả thời gian khởi động
  python3 benchmark/bench.py --only T1046-port-scan,T1190-sqli   # chạy thử vài kỹ thuật
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shlex
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

BENCH_VERSION = "1.0"
HERE = Path(__file__).resolve().parent
REPO = HERE.parent
LEVELS = ["informational", "low", "medium", "high", "critical"]
LEVEL_RANK = {l: i for i, l in enumerate(LEVELS)}

ATTACKER = os.environ.get("BENCH_ATTACKER", "attacker")
VICTIM = os.environ.get("BENCH_VICTIM", "debian13")
INDEXER = os.environ.get("BENCH_INDEXER", "wazuh.indexer")
FINDINGS = os.environ.get("BENCH_FINDINGS_INDEX", "wazuh-findings-v5-*")
EVENTS = os.environ.get("BENCH_EVENTS_INDEX", "wazuh-events-v5-*")
COMPOSE = shlex.split(os.environ.get("COMPOSE", "docker compose"))


def dotenv(key, default=""):
    """Đọc biến từ môi trường, nếu không có thì từ .env ở gốc repo (do scripts/setup.sh tạo)."""
    if os.environ.get(key):
        return os.environ[key]
    try:
        for line in (REPO / ".env").read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                return line.split("=", 1)[1].strip() or default
    except OSError:
        pass
    return default


# Mật khẩu tài khoản victim của lab: scripts/setup.sh sinh ngẫu nhiên vào .env
VICTIM_PASSWORD = dotenv("VICTIM_PASSWORD")
# Dải mạng lab: benchmark từ chối chạy nếu máy nạn nhân/attacker không nằm trong dải này
LAB_NET_PREFIX = dotenv("SOC_LAB_NET_PREFIX", "172.30.30")
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def now():
    return dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    m = re.match(r"(.*\.\d{6})\d*(.*)", s)  # cắt nano giây
    if m:
        s = m.group(1) + m.group(2)
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def log(msg):
    print(f"[bench {now():%H:%M:%S}] {msg}", flush=True)


def sh(cmd, inp=None, check=False, timeout=600):
    r = subprocess.run(cmd, input=inp, text=True, capture_output=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> {r.returncode}: {r.stderr.strip()[:400]}")
    return r


# ─────────────────────────── Catalogue ───────────────────────────
def load_scripts(folder):
    items = []
    for p in sorted(folder.glob("*.sh")):
        meta, body = {}, []
        for line in p.read_text(encoding="utf-8").splitlines():
            m = re.match(r"#\s*(id|attack|tactic|name|executor):\s*(.+)", line)
            if m and not body:
                meta[m.group(1)] = m.group(2).strip()
            else:
                body.append(line)
        meta["file"] = p.name
        meta["body"] = "\n".join(body).strip() + "\n"
        items.append(meta)
    return items


def catalogue_hash(items):
    h = hashlib.sha256()
    for it in items:
        h.update(it["file"].encode())
        h.update(it["body"].encode())
        h.update(it.get("executor", "").encode())
    return h.hexdigest()[:12]


# ─────────────────────────── Lab access ───────────────────────────
def indexer_password():
    f = REPO / "config/credentials/indexer.env"
    if os.environ.get("BENCH_INDEXER_PASSWORD"):
        return os.environ["BENCH_INDEXER_PASSWORD"]
    for line in f.read_text().splitlines():
        if line.startswith("WAZUH_INDEXER_ADMIN_PASSWORD="):
            return line.split("=", 1)[1]
    raise SystemExit("Không tìm thấy mật khẩu indexer (config/credentials/indexer.env)")


PASSWORD = None


def q(path, body=None, method=None):
    cmd = ["docker", "exec", "-i", INDEXER, "curl", "-sk", "-u", f"admin:{PASSWORD}",
           "-H", "Content-Type: application/json", f"https://localhost:9200/{path}"]
    if method:
        cmd[4:4] = ["-X", method]
    if body is not None:
        cmd += ["--data-binary", "@-"]
    r = sh(cmd, inp=json.dumps(body) if body is not None else None, timeout=60)
    try:
        return json.loads(r.stdout or "{}")
    except json.JSONDecodeError:
        return {}


def search_findings(t_from, t_to=None, size=2000):
    rng = {"gte": iso(t_from)}
    if t_to:
        rng["lt"] = iso(t_to)
    body = {"size": size, "sort": [{"@timestamp": "asc"}],
            "_source": ["@timestamp", "event.start", "event.created", "wazuh.rule.title",
                        "wazuh.rule.level", "wazuh.rule.mitre.technique.id", "wazuh.integration.name",
                        "wazuh.agent.name", "wazuh.space.name", "source.ip"],
            "query": {"range": {"@timestamp": rng}}}
    res = q(f"{FINDINGS}/_search?ignore_unavailable=true", body)
    out = []
    for h in res.get("hits", {}).get("hits", []):
        s = h["_source"]
        w = s.get("wazuh", {})
        rule = w.get("rule", {})
        mitre = (rule.get("mitre") or {}).get("technique", {}).get("id") or []
        out.append({
            "id": h["_id"],
            "ts": parse_ts(s.get("@timestamp")),
            "event_ts": parse_ts((s.get("event") or {}).get("start")),
            "title": rule.get("title", "?"),
            "level": rule.get("level", "informational"),
            "mitre": mitre if isinstance(mitre, list) else [mitre],
            "integration": (w.get("integration") or {}).get("name"),
            "agent": (w.get("agent") or {}).get("name"),
        })
    return out


def count_events(t_from, t_to):
    res = q(f"{EVENTS}/_count?ignore_unavailable=true",
            {"query": {"range": {"@timestamp": {"gte": iso(t_from), "lt": iso(t_to)}}}})
    return res.get("count", 0)


def container_ip(name, network=None):
    r = sh(["docker", "inspect", name, "--format", "{{json .NetworkSettings.Networks}}"], check=True)
    nets = json.loads(r.stdout)
    if network and network in nets:
        return nets[network]["IPAddress"], network
    return None, nets


def shared_network():
    """Mạng chung giữa attacker và máy nạn nhân (lab-net nếu đã tách mạng)."""
    _, a = container_ip(ATTACKER)
    _, v = container_ip(VICTIM)
    common = [n for n in a if n in v]
    if not common:
        raise SystemExit("attacker và máy nạn nhân không chung mạng Docker nào")
    n = common[0]
    return n, a[n]["IPAddress"], v[n]["IPAddress"]


def executor_cmd(kind, env):
    envs = sum((["-e", f"{k}={v}"] for k, v in env.items()), [])
    if kind == "attacker":
        return ["docker", "exec", "-i", *envs, ATTACKER, "bash", "-s"]
    if kind == "attacker-bg":
        return ["docker", "exec", "-d", *envs, ATTACKER, "bash", "-c"]
    if kind == "victim-user":
        return ["docker", "exec", "-i", "-u", "victim", "-w", "/home/victim", "-e", "HOME=/home/victim",
                *envs, VICTIM, "bash", "-s"]
    if kind == "victim-www":
        return ["docker", "exec", "-i", "-u", "www-data", "-w", "/tmp", *envs, VICTIM, "bash", "-s"]
    if kind == "victim-root":
        return ["docker", "exec", "-i", *envs, VICTIM, "bash", "-s"]
    if kind == "benign-client":
        net = env["LAB_NETWORK"]
        return ["docker", "run", "--rm", "-i", "--network", net, "--hostname", "office-pc",
                *envs, "--entrypoint", "bash", os.environ.get("BENCH_CLIENT_IMAGE", "mini-soc/attacker:latest"), "-s"]
    raise ValueError(kind)


def run_script(item, env, timeout=300):
    """Thân script: các dòng '@attacker:' / '@attacker-bg:' chạy trên attacker, còn lại theo executor."""
    default = item.get("executor", "attacker")
    segments, cur = [], []
    for line in item["body"].splitlines():
        m = re.match(r"@(attacker|attacker-bg):\s*(.*)", line)
        if m:
            if cur:
                segments.append((default, "\n".join(cur)))
                cur = []
            segments.append((m.group(1), m.group(2)))
        else:
            cur.append(line)
    if any(l.strip() for l in cur):
        segments.append((default, "\n".join(cur)))
    rc = 0
    for kind, code in segments:
        cmd = executor_cmd(kind, env)
        if kind == "attacker-bg":
            r = sh(cmd + [code], timeout=30)
        else:
            r = sh(cmd, inp=code + "\n", timeout=timeout)
        rc = rc or r.returncode
    return rc


# ─────────────────────────── Resource sampler ───────────────────────────
def parse_mem(s):
    m = re.match(r"([\d.]+)\s*([KMG]i?B|B)", s.strip())
    if not m:
        return 0.0
    v, u = float(m.group(1)), m.group(2)
    mult = {"B": 1 / 2**20, "KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1, "GiB": 1024, "GB": 1024}[u]
    return v * mult


class Sampler(threading.Thread):
    def __init__(self, interval=20):
        super().__init__(daemon=True)
        self.interval, self.samples, self.stop_ev = interval, [], threading.Event()

    def sample(self):
        r = sh(["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}"], timeout=60)
        snap = {}
        for line in r.stdout.splitlines():
            try:
                name, cpu, mem = line.split("\t")
                snap[name] = {"cpu": float(cpu.strip("%") or 0), "mem_mb": parse_mem(mem.split("/")[0])}
            except ValueError:
                continue
        if snap:
            self.samples.append(snap)

    def run(self):
        while not self.stop_ev.is_set():
            self.sample()
            self.stop_ev.wait(self.interval)

    def summary(self, names):
        if not self.samples:
            return {}
        per = {}
        for n in names:
            mem = [s[n]["mem_mb"] for s in self.samples if n in s]
            cpu = [s[n]["cpu"] for s in self.samples if n in s]
            if mem:
                per[n] = {"mem_mb_avg": round(statistics.mean(mem)), "mem_mb_peak": round(max(mem)),
                          "cpu_pct_avg": round(statistics.mean(cpu), 1)}
        tot = [sum(s[n]["mem_mb"] for n in names if n in s) for s in self.samples]
        totc = [sum(s[n]["cpu"] for n in names if n in s) for s in self.samples]
        return {"containers": per, "total_mem_mb_avg": round(statistics.mean(tot)),
                "total_mem_mb_peak": round(max(tot)), "total_cpu_pct_avg": round(statistics.mean(totc), 1),
                "samples": len(self.samples)}


# ─────────────────────────── Phases ───────────────────────────
def lab_containers():
    r = sh(["docker", "ps", "--format", "{{.Names}}"])
    names = r.stdout.split()
    return [n for n in names if n not in (ATTACKER, "mock-services") and not n.startswith("bench-")]


def wait_ready(max_wait=900):
    log("Chờ lab sẵn sàng (content-init xong, manager đồng bộ space custom, agent hoạt động)...")
    t0 = time.time()
    while time.time() - t0 < max_wait:
        st = sh(["docker", "inspect", "wazuh.content-init", "--format", "{{.State.Status}} {{.State.ExitCode}}"]).stdout.strip()
        synced = "Successfully synchronized space 'custom'" in sh(["docker", "logs", "wazuh.manager"]).stderr + \
            sh(["docker", "logs", "wazuh.manager"]).stdout
        health = sh(["docker", "inspect", VICTIM, "--format", "{{.State.Health.Status}}"]).stdout.strip()
        if st in ("exited 0", "") and synced and health == "healthy":
            return round(time.time() - t0)
        time.sleep(10)
    raise SystemExit("Lab chưa sẵn sàng sau %ds" % max_wait)


def fresh_start():
    log("--fresh: xoá lab (down -v) và dựng lại để đo thời gian khởi động")
    sh(COMPOSE + ["down", "-v"], timeout=600)
    t0 = time.time()
    r = sh(COMPOSE + ["up", "-d", "--build"], timeout=1800)
    if r.returncode != 0:
        print(r.stdout[-2000:], r.stderr[-2000:])
        raise SystemExit("docker compose up lỗi")
    wait_ready()
    return round(time.time() - t0)


PREP = r"""
set +e
# Dọn dấu vết của lần chạy trước (để mỗi lần đo bắt đầu như nhau)
userdel -r svc-backup 2>/dev/null
rm -f /etc/cron.d/sysupdate /etc/systemd/system/dbus-helper.service /etc/systemd/system/multi-user.target.wants/dbus-helper.service
rm -f /var/tmp/.sysd /tmp/.cache-update /var/www/html/uploads/*.php /var/www/html/uploads/*.phtml /home/victim/notes.txt /dev/shm/.x11-lock
sed -i '/^sysbackup:/d' /etc/passwd /etc/shadow
sed -i "/id > \/dev\/null/d" /etc/crontab
sed -i '/bench@attacker/d' /home/victim/.ssh/authorized_keys 2>/dev/null
sed -i '/8000\/x | bash/d' /home/victim/.bashrc
rm -f /home/victim/.bash_history
rm -rf /var/www/html/docs && mkdir -p /var/www/html/docs
for i in 1 2 3 4 5; do printf 'Báo cáo nội bộ số %s\n%s\n' "$i" "$(seq 1 50)" > /var/www/html/docs/report-$i.txt; done
chmod -R a+rX /var/www/html/docs
fail2ban-client unban --all >/dev/null 2>&1
ufw --force enable >/dev/null 2>&1
exit 0
"""


def prepare(env):
    log("Chuẩn bị: dọn dấu vết lần trước, tạo dữ liệu mẫu, bật HTTP server trên attacker")
    sh(executor_cmd("victim-root", {}), inp=PREP, timeout=120)
    setup = (f"mkdir -p /srv/www && printf '%s' '{EICAR}' > /srv/www/payload.bin && echo id > /srv/www/x && "
             "{ [ -f /srv/http.pid ] && kill $(cat /srv/http.pid) 2>/dev/null; true; }")
    sh(["docker", "exec", ATTACKER, "bash", "-c", setup], timeout=30)
    sh(["docker", "exec", "-d", "-w", "/srv/www", ATTACKER, "bash", "-c",
        "echo $$ > /srv/http.pid; exec python3 -m http.server 8000"], timeout=30)
    time.sleep(2)
    r = sh(executor_cmd("victim-user", {}), inp=f"curl -s -o /dev/null -w '%{{http_code}}' http://{env['ATTACKER_IP']}:8000/x\n")
    if r.stdout.strip() != "200":
        log(f"CẢNH BÁO: máy nạn nhân không tải được từ HTTP server trên attacker ({r.stdout.strip() or r.stderr.strip()[:100]})")


def attribute(findings, windows):
    """Gán finding cho kỹ thuật theo thời điểm sự kiện (event.start, nếu không có thì @timestamp).
    Log Apache/auth chỉ chính xác tới giây nên cửa sổ được lùi 2 giây; khi chồng nhau,
    cửa sổ bắt đầu muộn hơn (kỹ thuật vừa chạy) được ưu tiên."""
    for f in findings:
        t = f["event_ts"] or f["ts"]
        f["window"] = None
        for w in reversed(windows):
            if w["start"] - dt.timedelta(seconds=2) <= t < w["end"]:
                f["window"] = w["id"]
                break
    return findings


def load_noise_filters():
    p = HERE / "noise-filters.txt"
    pats = []
    if p.exists():
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                pats.append(re.compile(line))
    return pats


def summarize_findings(fs):
    by_title = {}
    for f in fs:
        k = f["title"]
        by_title.setdefault(k, {"title": k, "level": f["level"], "count": 0, "mitre": sorted(set(f["mitre"]))})
        by_title[k]["count"] += 1
    return sorted(by_title.values(), key=lambda x: (-LEVEL_RANK.get(x["level"], 0), -x["count"]))


def host_info():
    info = {"os": platform.platform(), "python": platform.python_version()}
    try:
        info["cpus"] = os.cpu_count()
        with open("/proc/meminfo") as f:
            info["mem_gb"] = round(int(f.readline().split()[1]) / 2**20, 1)
    except OSError:
        pass
    info["docker"] = sh(["docker", "version", "--format", "{{.Server.Version}}"]).stdout.strip()
    return info


def git_info():
    def g(*a):
        return sh(["git", "-C", str(REPO), *a]).stdout.strip()
    return {"commit": g("rev-parse", "--short", "HEAD"), "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": bool(g("status", "--porcelain", "--untracked-files=no")),
            "remote": re.sub(r"https://[^@]*@", "https://", g("remote", "get-url", "origin"))}


def ser_t(x):
    return iso(x) if isinstance(x, dt.datetime) else x


def score(meta, timeline, techniques_meta, resources):
    """Chấm điểm từ dòng thời gian của lượt đo + finding trong indexer (dùng cho cả --rescore)."""
    T = {k: parse_ts(v) if isinstance(v, str) else v for k, v in timeline.items() if k != "windows"}
    windows = [{**w, "start": parse_ts(w["start"]), "end": parse_ts(w["end"])} for w in timeline["windows"]]
    filters = load_noise_filters()
    findings = [f for f in search_findings(T["run_start"] - dt.timedelta(seconds=5), T["run_end"] + dt.timedelta(seconds=5))
                if f["ts"]]
    for f in findings:
        f["self_noise"] = any(p.search(f["title"]) for p in filters)
    real = [f for f in findings if not f["self_noise"]]
    ev = lambda f: f["event_ts"] or f["ts"]
    noise = [f for f in real if T["quiet_start"] <= ev(f) < T["quiet_end"]]
    attack_findings = attribute([f for f in real if windows and ev(f) >= windows[0]["start"] - dt.timedelta(seconds=2)], windows)

    results = []
    for w in windows:
        t = techniques_meta[w["id"]]
        fs = [f for f in attack_findings if f["window"] == w["id"]]
        relevant = [f for f in fs if LEVEL_RANK.get(f["level"], 0) >= LEVEL_RANK["low"]]
        lat = sorted((f["ts"] - w["start"]).total_seconds() for f in relevant)
        parent = t.get("attack", "").split(".")[0]
        tagged = [f for f in relevant if any(m == t.get("attack") or m.split(".")[0] == parent for m in f["mitre"])]
        maxlvl = max((f["level"] for f in relevant), key=lambda l: LEVEL_RANK.get(l, 0), default=None)
        results.append({
            "id": w["id"], "attack": t.get("attack"), "tactic": t.get("tactic"), "name": t.get("name"),
            "executor": t.get("executor"), "exit_code": w.get("rc"),
            "detected": bool(relevant), "max_level": maxlvl,
            "detected_medium_plus": any(LEVEL_RANK.get(f["level"], 0) >= LEVEL_RANK["medium"] for f in relevant),
            "attack_tag_match": bool(tagged),
            "first_alert_s": round(lat[0], 1) if lat else None,
            "findings": len(fs),
            "rules": summarize_findings(fs),
        })

    fp = None
    if T.get("benign_start"):
        bf = [f for f in real if T["benign_start"] <= ev(f) < T["benign_until"]]
        fp = {"total": len(bf),
              "by_level": {l: sum(1 for f in bf if f["level"] == l) for l in LEVELS},
              "medium_plus": sum(1 for f in bf if LEVEL_RANK.get(f["level"], 0) >= LEVEL_RANK["medium"]),
              "rules": summarize_findings(bf)}

    n = len(results)
    det = [r for r in results if r["detected"]]
    lats = [r["first_alert_s"] for r in det if r["first_alert_s"] is not None]
    by_tactic = {}
    for r in results:
        bt = by_tactic.setdefault(r["tactic"], {"total": 0, "detected": 0})
        bt["total"] += 1
        bt["detected"] += int(r["detected"])
    self_noise = [f for f in findings if f["self_noise"]]
    summary = {
        "coverage_pct": round(100 * len(det) / n, 1) if n else 0,
        "detected": len(det), "techniques": n,
        "medium_plus_pct": round(100 * sum(r["detected_medium_plus"] for r in results) / n, 1) if n else 0,
        "attack_tag_match_pct": round(100 * sum(r["attack_tag_match"] for r in results) / n, 1) if n else 0,
        "median_first_alert_s": round(statistics.median(lats), 1) if lats else None,
        "p90_first_alert_s": round(sorted(lats)[int(0.9 * (len(lats) - 1))], 1) if lats else None,
        "benign_findings": fp["total"] if fp else None,
        "benign_medium_plus": fp["medium_plus"] if fp else None,
        "idle_noise_findings": len(noise),
        "self_noise_findings": len(self_noise),
        "events_ingested": count_events(T["run_start"], T["run_end"]),
        "total_findings": len(findings),
        "startup_s": timeline.get("startup_s"),
        "mem_mb_peak": resources.get("total_mem_mb_peak"),
        "index_store_mb": timeline.get("index_store_mb"),
    }
    return {**meta, "summary": summary, "by_tactic": by_tactic, "techniques": results, "benign": fp,
            "idle_noise": summarize_findings(noise), "self_noise": summarize_findings(self_noise),
            "resources": resources, "timeline": timeline,
            "techniques_meta": techniques_meta}


def write_result(out, outdir, label, started):
    Path(outdir).mkdir(parents=True, exist_ok=True)
    fn = Path(outdir) / f"{label}-{started:%Y%m%dT%H%M%SZ}.json"
    fn.write_text(json.dumps(out, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    print_table(out)
    log(f"Kết quả: {fn}")
    return fn


def main():
    global PASSWORD
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--label", default="run", help="tên phương án đang đo, ví dụ baseline, suricata-et-open")
    ap.add_argument("--notes", default="", help="ghi chú mô tả phương án")
    ap.add_argument("--fresh", action="store_true", help="down -v rồi up --build, đo thời gian khởi động")
    ap.add_argument("--settle", type=int, default=int(os.environ.get("BENCH_SETTLE", 50)),
                    help="giây chờ sau mỗi kỹ thuật trước khi chạy kỹ thuật kế (mặc định 50)")
    ap.add_argument("--tail", type=int, default=150, help="giây chờ thêm sau kỹ thuật cuối để detector chạy hết")
    ap.add_argument("--quiet", type=int, default=60, help="giây đo nhiễu nền khi lab nhàn rỗi")
    ap.add_argument("--catalogue", default="techniques",
                    help="thư mục kỹ thuật: techniques (bộ chính) hoặc holdout (bộ né, kiểm tra luật có học vẹt không)")
    ap.add_argument("--only", default="", help="chỉ chạy các id kỹ thuật này (phân cách bằng dấu phẩy)")
    ap.add_argument("--skip-benign", action="store_true")
    ap.add_argument("--rescore", metavar="FILE", help="chấm lại một file kết quả (lab vẫn còn dữ liệu của lượt đó)")
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()
    PASSWORD = indexer_password()

    if a.rescore:
        old = json.loads(Path(a.rescore).read_text(encoding="utf-8"))
        meta = {k: old[k] for k in ("schema", "bench_version", "label", "notes", "catalogue", "git", "host",
                                    "started", "finished", "settings")}
        meta["bench_version"] = BENCH_VERSION
        out = score(meta, old["timeline"], old["techniques_meta"], old.get("resources", {}))
        write_result(out, a.out, old["label"], parse_ts(old["started"]))
        return

    techniques = load_scripts(HERE / a.catalogue)
    benign = load_scripts(HERE / "benign")
    full_catalogue = catalogue_hash(techniques + benign)
    if a.only:
        keep = set(a.only.split(","))
        techniques = [t for t in techniques if t["id"] in keep]

    startup = fresh_start() if a.fresh else None
    wait_ready()
    net, attacker_ip, victim_ip = shared_network()
    for who, ip in (("máy nạn nhân", victim_ip), ("attacker", attacker_ip)):
        if not ip.startswith(LAB_NET_PREFIX + "."):
            raise SystemExit(f"Từ chối: {who} ({ip}) không thuộc mạng lab {LAB_NET_PREFIX}.0/24. "
                             "Benchmark chỉ chạy với các container của lab mini-SOC.")
    if not VICTIM_PASSWORD:
        raise SystemExit("Thiếu VICTIM_PASSWORD (chạy ./scripts/setup.sh rồi docker compose up -d lại)")
    env = {"TARGET": VICTIM, "ATTACKER_IP": attacker_ip, "VICTIM_PASSWORD": VICTIM_PASSWORD, "LAB_NETWORK": net}
    prepare(env)

    sampler = Sampler()
    sampler.start()
    tl = {"startup_s": startup}
    tl["run_start"] = now()
    log(f"Chờ {a.quiet + 30}s cho các sự kiện của bước chuẩn bị lắng xuống rồi đo nhiễu nền...")
    time.sleep(30)
    tl["quiet_start"] = now()
    time.sleep(a.quiet)
    tl["quiet_end"] = now()
    time.sleep(3)  # log Apache/auth chỉ chính xác tới giây: chừa khoảng trống giữa các pha

    # ── Hoạt động bình thường (đo báo nhầm) ──
    if not a.skip_benign:
        tl["benign_start"] = now()
        for b in benign:
            log(f"[bình thường] {b['name']}")
            run_script(b, env)
        tl["benign_end"] = now()
        log(f"Chờ {a.settle + 40}s để detector xử lý hoạt động bình thường...")
        time.sleep(a.settle + 40)
        tl["benign_until"] = now()
        time.sleep(3)

    # ── Tấn công ──
    windows = []
    for i, t in enumerate(techniques):
        start = now()
        log(f"[{i + 1}/{len(techniques)}] {t['id']}: {t['name']}")
        rc = run_script(t, env)
        done = now()
        windows.append({"id": t["id"], "start": start, "action_end": done, "rc": rc})
        time.sleep(max(0, a.settle - (now() - done).total_seconds()))
    for j, w in enumerate(windows):
        w["end"] = windows[j + 1]["start"] if j + 1 < len(windows) else now() + dt.timedelta(seconds=a.tail)
    log(f"Chờ {a.tail}s cho detector chạy hết...")
    time.sleep(a.tail)
    tl["run_end"] = now()
    sampler.stop_ev.set()
    sampler.sample()
    idx = q("_cat/indices/wazuh-*?format=json&bytes=b") or []
    tl["index_store_mb"] = round(sum(int(i.get("store.size") or 0) for i in idx if isinstance(i, dict)) / 2**20, 1)
    tl["windows"] = [{k: ser_t(v) for k, v in w.items()} for w in windows]
    timeline = {k: ser_t(v) for k, v in tl.items()}

    meta = {
        "schema": "mini-soc-benchmark/1", "bench_version": BENCH_VERSION,
        "label": a.label, "notes": a.notes,
        "catalogue": {"name": a.catalogue, "hash": full_catalogue, "techniques": len(techniques), "only": a.only or None},
        "git": git_info(), "host": host_info(),
        "started": timeline["run_start"], "finished": timeline["run_end"],
        "settings": {"settle_s": a.settle, "tail_s": a.tail, "quiet_s": a.quiet},
    }
    tmeta = {t["id"]: {k: t.get(k) for k in ("attack", "tactic", "name", "executor", "file")} for t in techniques}
    out = score(meta, timeline, tmeta, sampler.summary(lab_containers()))
    write_result(out, a.out, a.label, tl["run_start"])


def print_table(r):
    s = r["summary"]
    print()
    print(f"== {r['label']}  (commit {r['git']['commit']}{'+dirty' if r['git']['dirty'] else ''}, catalogue {r['catalogue']['hash']})")
    print(f"{'KỸ THUẬT':34} {'ATT&CK':10} {'PHÁT HIỆN':10} {'MỨC':9} {'TAG':4} {'TRỄ(s)':7}")
    for t in r["techniques"]:
        print(f"{t['id'][:34]:34} {t['attack']:10} {'CÓ' if t['detected'] else '—':10} "
              f"{(t['max_level'] or '-'):9} {'✔' if t['attack_tag_match'] else ' ':4} "
              f"{t['first_alert_s'] if t['first_alert_s'] is not None else '-':>7}")
    print(f"\nPhủ: {s['detected']}/{s['techniques']} ({s['coverage_pct']}%)  medium+: {s['medium_plus_pct']}%  "
          f"gắn đúng ATT&CK: {s['attack_tag_match_pct']}%  trễ trung vị: {s['median_first_alert_s']}s  "
          f"báo nhầm (medium+/tổng): {s['benign_medium_plus']}/{s['benign_findings']}  "
          f"nhiễu tự sinh: {s.get('self_noise_findings')}  "
          f"RAM đỉnh: {s['mem_mb_peak']} MB  index: {s['index_store_mb']} MB")


if __name__ == "__main__":
    main()
