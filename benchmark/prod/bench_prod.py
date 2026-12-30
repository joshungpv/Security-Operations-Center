#!/usr/bin/env python3
"""mini-SOC benchmark cho bản PRODUCTION: đo một máy Ubuntu thật đã cài agent bằng install-agent.sh.

Khác benchmark lab (benchmark/bench.py):
  - Máy được đo là một server Ubuntu thật (kernel thật, có thể bật auditd), không phải container.
  - Chỉ chạy các kỹ thuật "tại chỗ" (kiểu Atomic Red Team: giả định kẻ tấn công đã có shell với quyền
    user / www-data / root), không quét mạng, không brute force, không tấn công web từ ngoài vào.
  - Script chạy trên MÁY QUẢN LÝ (nơi có container wazuh.indexer), điều khiển máy thử qua SSH
    bằng một user benchmark riêng; finding được lọc theo tên agent của máy thử.

CHỈ dùng với MÁY THỬ của chính bạn (VM/VPS dùng một lần, có snapshot). Các kỹ thuật tạo user cửa hậu,
cron, unit systemd, file SUID, xoá log... rồi được dọn lại, nhưng đừng chạy trên server đang phục vụ.

  # 1 lần: đưa khoá SSH của benchmark lên máy thử (cần root hoặc sudo trên máy thử)
  python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --setup --yes-test-server
  # đo (≈25 phút), rồi so sánh khi bật / tắt auditd
  python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --label prod-auditd --yes-test-server
  python3 benchmark/compare.py prod-noauditd.json prod-auditd.json
  # xong: gỡ user benchmark và mọi dấu vết
  python3 benchmark/prod/bench_prod.py --target 10.0.0.21 --agent web-01 --teardown --yes-test-server
"""
import argparse
import datetime as dt
import json
import os
import shlex
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import bench  # noqa: E402  (dùng lại phần chấm điểm, catalogue, truy vấn indexer)

U = os.environ.get("BENCH_USER", "minisoc-bench")
KEY = Path(os.environ.get("BENCH_SSH_KEY", Path.home() / ".ssh" / "minisoc-bench"))
SSH_OPTS = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=15"]
TARGET = None
AGENT = None
HTTP_DIR = None


def ssh(user, cmd):
    return ["ssh", "-i", str(KEY), *SSH_OPTS, f"{user}@{TARGET}", cmd]


def run_target(kind, code, env, timeout=300):
    """Chạy một đoạn script trên máy thử với quyền tương ứng executor của kỹ thuật."""
    exports = "".join(f"export {k}={shlex.quote(str(v))}\n" for k, v in env.items())
    if kind == "victim-user":
        cmd = ssh(U, "cd ~ && bash -s")
    elif kind == "victim-root":
        cmd = ssh(U, "sudo -n /usr/local/sbin/minisoc-bench-root")
    elif kind == "victim-www":
        cmd = ssh(U, "sudo -n /usr/local/sbin/minisoc-bench-www")
    else:
        raise ValueError(kind)
    return bench.sh(cmd, inp=exports + code + "\n", timeout=timeout)


def run_local(kind, code, env):
    """Dòng '@attacker:' chạy trên máy quản lý (đầu kia của reverse shell / HTTP server mẫu)."""
    e = {**os.environ, **{k: str(v) for k, v in env.items()}}
    # Đầu nghe của reverse shell dùng Python thay cho nc: nếu máy quản lý cũng là máy được đo
    # (môi trường thử một máy), "nc" phía máy quản lý sẽ tự kích hoạt luật "Netcat executed".
    m = bench.re.search(r"timeout (\d+) nc -lnp (\d+)", code)
    if m:
        code = (f"timeout {m.group(1)} {shlex.quote(sys.executable)} -c " + shlex.quote(
            "import socket;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);"
            f"s.bind(('0.0.0.0',{m.group(2)}));s.listen(1);c,_=s.accept();c.recv(65536)"))
    if kind == "attacker-bg":
        subprocess.Popen(["bash", "-c", code], env=e, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        return subprocess.CompletedProcess([], 0, "", "")
    return subprocess.run(["bash", "-s"], input=code + "\n", text=True, capture_output=True, env=e, timeout=300)


def run_script(item, env, timeout=300):
    default = item.get("executor", "victim-user")
    segments, cur = [], []
    for line in item["body"].splitlines():
        m = bench.re.match(r"@(attacker|attacker-bg):\s*(.*)", line)
        if m:
            if cur:
                segments.append((default, "\n".join(cur)))
                cur = []
            segments.append((m.group(1), m.group(2)))
        else:
            cur.append(line)
    if any(line.strip() for line in cur):
        segments.append((default, "\n".join(cur)))
    rc = 0
    for kind, code in segments:
        r = run_local(kind, code, env) if kind.startswith("attacker") else run_target(kind, code, env, timeout)
        rc = rc or r.returncode
    return rc


# ── Finding/sự kiện chỉ của máy thử (máy quản lý có thể có nhiều agent) ──
_orig_q = bench.q
_orig_filters = bench.load_noise_filters


def load_noise_filters():
    """Mẫu nhiễu của benchmark lab + của benchmark production (+ BENCH_EXTRA_NOISE nếu có)."""
    pats = _orig_filters()
    files = [HERE / "noise-filters.txt"] + ([Path(os.environ["BENCH_EXTRA_NOISE"])]
                                            if os.environ.get("BENCH_EXTRA_NOISE") else [])
    for p in files:
        for line in p.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                pats.append(bench.re.compile(line))
    return pats


def q_agent(path, body=None, method=None):
    if body and AGENT and "query" in body and ("_search" in path or "_count" in path):
        body = {**body, "query": {"bool": {"must": [body["query"]],
                                           "filter": [{"term": {"wazuh.agent.name": AGENT}}]}}}
    return _orig_q(path, body, method)


class TargetSampler(threading.Thread):
    """RAM/CPU của auditd + các tiến trình Wazuh agent trên máy thử, và tốc độ ghi audit.log."""
    # Đọc thẳng /proc (không gọi ps) để chính việc đo không kích hoạt luật "Process discovery via ps"
    CMD = r"""
for n in auditd wazuh-agentd wazuh-logcollec wazuh-syscheckd wazuh-modulesd wazuh-execd fail2ban-server; do
  for d in /proc/[0-9]*; do
    [ "$(cat $d/comm 2>/dev/null)" = "$n" ] || continue
    echo "$n $(awk '/^VmRSS/ {print $2}' $d/status 2>/dev/null || echo 0) 0"
  done
done
echo AUDIT $(stat -c %s /var/log/audit/audit.log 2>/dev/null || echo 0)
"""

    def __init__(self, interval=60):
        super().__init__(daemon=True)
        self.interval, self.samples, self.stop_ev = interval, [], threading.Event()
        self.audit_bytes, self._last = 0, None

    def sample(self):
        r = bench.sh(ssh(U, "sudo -n /usr/local/sbin/minisoc-bench-root"), inp=self.CMD, timeout=60)
        per, total = {}, 0
        for line in r.stdout.splitlines():
            parts = line.split()
            if parts and parts[0] == "AUDIT":
                size = int(parts[1])
                if self._last is not None:
                    self.audit_bytes += size - self._last if size >= self._last else size
                self._last = size
            elif len(parts) == 3:
                name, rss, cpu = parts[0], int(parts[1]) / 1024, float(parts[2])
                p = per.setdefault(name, {"mem_mb": 0.0, "cpu": 0.0})
                p["mem_mb"] += rss
                p["cpu"] += cpu
                total += rss
        self.samples.append({"t": time.time(), "procs": per, "total_mb": total})

    def run(self):
        while not self.stop_ev.is_set():
            self.sample()
            self.stop_ev.wait(self.interval)

    def summary(self):
        if not self.samples:
            return {}
        names = sorted({n for s in self.samples for n in s["procs"]})
        per = {}
        for n in names:
            m = [s["procs"][n]["mem_mb"] for s in self.samples if n in s["procs"]]
            per[n] = {"mem_mb_avg": round(statistics.mean(m)), "mem_mb_peak": round(max(m))}
        dur = max(1.0, self.samples[-1]["t"] - self.samples[0]["t"])
        return {"processes": per, "total_mem_mb_peak": round(max(s["total_mb"] for s in self.samples)),
                "audit_log_kb_per_min": round(self.audit_bytes / 1024 / dur * 60, 1), "samples": len(self.samples)}


def target_info():
    script = r"""
. /etc/os-release; echo "os=$PRETTY_NAME"; echo "kernel=$(uname -r)"
echo "pid1=$(cat /proc/1/comm)"; echo "virt=$(systemd-detect-virt 2>/dev/null || echo unknown)"
echo "mem_gb=$(awk '/MemTotal/ {printf "%.1f", $2/1048576}' /proc/meminfo)"; echo "cpus=$(nproc)"
if command -v auditctl >/dev/null && auditctl -s 2>/dev/null | grep -q '^enabled 1'; then
  echo "auditd=on"; echo "audit_rules=$(auditctl -l 2>/dev/null | grep -vc '^No rules')"
  auditctl -l 2>/dev/null | grep -q 'auid>=1000.*key=exec' && echo "audit_exec=users" || echo "audit_exec=all"
else echo "auditd=off"; fi
echo "agent=$(sed -n "s/^status='\(.*\)'/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null)"
echo "mode=$(cat /etc/mini-soc/mode 2>/dev/null)"
"""
    r = bench.sh(ssh(U, "sudo -n /usr/local/sbin/minisoc-bench-root"), inp=script, timeout=60)
    info = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    return info


def start_http(attacker_ip):
    global HTTP_DIR
    HTTP_DIR = tempfile.mkdtemp(prefix="minisoc-bench-www-")
    Path(HTTP_DIR, "payload.bin").write_text(bench.EICAR)
    Path(HTTP_DIR, "x").write_text("id\n")
    port = int(os.environ.get("BENCH_HTTP_PORT", 8000))
    proc = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "0.0.0.0"], cwd=HTTP_DIR,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    r = run_target("victim-user", f"curl -s -o /dev/null -w '%{{http_code}}' http://{attacker_ip}:{port}/x", {})
    if r.stdout.strip() != "200":
        bench.log(f"CẢNH BÁO: máy thử không tải được từ {attacker_ip}:{port} (tường lửa?). "
                  "Kỹ thuật tải công cụ / cron / reverse shell sẽ chỉ chạy một nửa.")
    return proc


def setup(setup_user):
    if not KEY.exists():
        KEY.parent.mkdir(parents=True, exist_ok=True)
        bench.sh(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "minisoc-bench", "-f", str(KEY)], check=True)
    pub = KEY.with_suffix(".pub").read_text().strip()
    script = (HERE / "target-setup.sh").read_text()
    sudo = "" if setup_user == "root" else "sudo "
    cmd = ["ssh", *SSH_OPTS[2:], f"{setup_user}@{TARGET}", f"{sudo}bash -s -- {shlex.quote(pub)}"]
    r = subprocess.run(cmd, input=script, text=True)
    if r.returncode:
        raise SystemExit("Chuẩn bị máy thử lỗi")
    bench.log(f"Máy thử đã sẵn sàng: user {U}, khoá {KEY}")


def load_catalogue(names):
    skip = {}
    for line in (HERE / "skip.txt").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            k, _, why = line.partition(" ")
            skip[k] = why.strip()
    items = []
    for n in names:
        for t in bench.load_scripts(HERE.parent / n):
            if t.get("executor", "").startswith("victim") and t["id"] not in skip:
                items.append(t)
    return items, skip


def main():
    global TARGET, AGENT
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", required=True, help="IP/tên của máy thử (SSH)")
    ap.add_argument("--agent", required=True, help="tên agent Wazuh của máy thử (lọc finding)")
    ap.add_argument("--yes-test-server", action="store_true",
                    help="xác nhận đây là máy thử của bạn, không phải server đang phục vụ")
    ap.add_argument("--setup", action="store_true", help="tạo user benchmark + khoá SSH trên máy thử rồi thoát")
    ap.add_argument("--setup-user", default="root", help="tài khoản có root/sudo dùng một lần cho --setup")
    ap.add_argument("--teardown", action="store_true", help="dọn dấu vết và gỡ user benchmark rồi thoát")
    ap.add_argument("--attacker-ip", default="", help="IP của máy này nhìn từ máy thử (mặc định tự dò)")
    ap.add_argument("--label", default="prod")
    ap.add_argument("--notes", default="")
    ap.add_argument("--catalogue", default="techniques,holdout",
                    help="thư mục kỹ thuật trong benchmark/, phân cách bằng dấu phẩy (mặc định cả bộ chính và bộ né)")
    ap.add_argument("--only", default="")
    ap.add_argument("--settle", type=int, default=50)
    ap.add_argument("--tail", type=int, default=150)
    ap.add_argument("--quiet", type=int, default=60)
    ap.add_argument("--skip-benign", action="store_true")
    ap.add_argument("--out", default=str(HERE.parent / "results"))
    ap.add_argument("--rescore", metavar="FILE", help="chấm lại file kết quả (dữ liệu lượt đó vẫn còn trong indexer)")
    a = ap.parse_args()
    if not a.yes_test_server:
        raise SystemExit("Benchmark tạo user cửa hậu, cron, file SUID, xoá log... trên máy được đo. "
                         "Chỉ chạy trên MÁY THỬ của bạn, rồi thêm --yes-test-server.")
    TARGET, AGENT = a.target, a.agent
    bench.load_noise_filters = load_noise_filters
    if a.rescore:
        bench.PASSWORD = bench.indexer_password()
        bench.q = q_agent
        old = json.loads(Path(a.rescore).read_text(encoding="utf-8"))
        meta = {k: old[k] for k in ("schema", "bench_version", "label", "notes", "catalogue", "git", "host",
                                    "target", "started", "finished", "settings")}
        out = bench.score(meta, old["timeline"], old["techniques_meta"], old.get("resources", {}))
        out["summary"]["mem_mb_peak"] = old["summary"].get("mem_mb_peak")
        out["summary"]["audit_log_kb_per_min"] = old["summary"].get("audit_log_kb_per_min")
        bench.write_result(out, a.out, old["label"], bench.parse_ts(old["started"]))
        return
    if a.setup:
        setup(a.setup_user)
        return
    if a.teardown:
        run_target("victim-root", (HERE / "target-cleanup.sh").read_text().replace('"${1:-}"', '"--all"'), {})
        bench.log("Đã dọn dấu vết và gỡ user benchmark trên máy thử")
        return

    bench.PASSWORD = bench.indexer_password()
    bench.q = q_agent
    names = [n.strip() for n in a.catalogue.split(",") if n.strip()]
    techniques, skipped = load_catalogue(names)
    benign = [b for b in bench.load_scripts(HERE.parent / "benign") if b.get("executor", "").startswith("victim")]
    benign += bench.load_scripts(HERE / "benign")
    full_hash = bench.catalogue_hash(techniques + benign)
    if a.only:
        keep = set(a.only.split(","))
        techniques = [t for t in techniques if t["id"] in keep]

    attacker_ip = a.attacker_ip or run_target("victim-user", "echo ${SSH_CLIENT%% *}", {}).stdout.strip()
    if not attacker_ip:
        raise SystemExit("Không dò được IP của máy này nhìn từ máy thử: dùng --attacker-ip")
    env = {"TARGET": TARGET, "ATTACKER_IP": attacker_ip}
    tinfo = target_info()
    bench.log(f"Máy thử: {tinfo.get('os')} kernel {tinfo.get('kernel')}, auditd={tinfo.get('auditd')} "
              f"({tinfo.get('audit_rules', 0)} luật), agent={tinfo.get('agent')}")
    if tinfo.get("agent") != "connected":
        bench.log("CẢNH BÁO: agent trên máy thử không ở trạng thái connected")

    bench.log("Chuẩn bị: dọn dấu vết lần trước, tạo dữ liệu mẫu, bật HTTP server mẫu trên máy này")
    run_target("victim-root", (HERE / "target-cleanup.sh").read_text(), {})
    http = start_http(attacker_ip)

    mgr = bench.Sampler()
    tgt = TargetSampler()
    mgr.start()
    tgt.start()
    tl = {"startup_s": None, "run_start": bench.now()}
    time.sleep(30)
    tl["quiet_start"] = bench.now()
    time.sleep(a.quiet)
    tl["quiet_end"] = bench.now()
    time.sleep(3)
    if not a.skip_benign:
        tl["benign_start"] = bench.now()
        for b in benign:
            bench.log(f"[bình thường] {b['name']}")
            run_script(b, env)
        tl["benign_end"] = bench.now()
        time.sleep(a.settle + 40)
        tl["benign_until"] = bench.now()
        time.sleep(3)

    windows = []
    for i, t in enumerate(techniques):
        start = bench.now()
        bench.log(f"[{i + 1}/{len(techniques)}] {t['id']}: {t['name']}")
        rc = run_script(t, env)
        done = bench.now()
        windows.append({"id": t["id"], "start": start, "action_end": done, "rc": rc})
        time.sleep(max(0, a.settle - (bench.now() - done).total_seconds()))
    for j, w in enumerate(windows):
        w["end"] = windows[j + 1]["start"] if j + 1 < len(windows) else bench.now() + dt.timedelta(seconds=a.tail)
    bench.log(f"Chờ {a.tail}s cho detector chạy hết...")
    time.sleep(a.tail)
    tl["run_end"] = bench.now()
    for s in (mgr, tgt):
        s.stop_ev.set()
        s.sample()
    http.terminate()
    run_target("victim-root", (HERE / "target-cleanup.sh").read_text(), {})
    tl["index_store_mb"] = None
    tl["windows"] = [{k: bench.ser_t(v) for k, v in w.items()} for w in windows]
    timeline = {k: bench.ser_t(v) for k, v in tl.items()}
    meta = {
        "schema": "mini-soc-benchmark/1", "bench_version": bench.BENCH_VERSION + "-prod",
        "label": a.label, "notes": a.notes,
        "catalogue": {"name": "prod:" + "+".join(names), "hash": full_hash, "techniques": len(techniques),
                      "only": a.only or None, "skipped": skipped},
        "git": bench.git_info(), "host": bench.host_info(), "target": tinfo,
        "started": timeline["run_start"], "finished": timeline["run_end"],
        "settings": {"settle_s": a.settle, "tail_s": a.tail, "quiet_s": a.quiet},
    }
    tmeta = {t["id"]: {k: t.get(k) for k in ("attack", "tactic", "name", "executor", "file")} for t in techniques}
    resources = mgr.summary([n for n in bench.lab_containers() if n.startswith("wazuh.")])
    resources["target"] = tgt.summary()
    out = bench.score(meta, timeline, tmeta, resources)
    out["summary"]["mem_mb_peak"] = resources["target"].get("total_mem_mb_peak")
    out["summary"]["audit_log_kb_per_min"] = resources["target"].get("audit_log_kb_per_min")
    bench.write_result(out, a.out, a.label, tl["run_start"])


if __name__ == "__main__":
    main()
