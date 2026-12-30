#!/usr/bin/env python3
"""mini-SOC responder – phản ứng tự động CÓ GIỚI HẠN ngay trên máy được giám sát.

Đọc các tín hiệu tin cậy cao ghi ở máy này rồi chặn / khoá / cô lập, LUÔN kèm:
  - danh sách loại trừ (IP quản trị trong /etc/mini-soc/admin-ips + EXCLUDE_IPS + manager + localhost + IP của chính máy;
    user root và nhóm sudo không bị khoá trừ khi bật LOCK_ADMINS),
  - tự hoàn tác sau TTL (kể cả khi responder khởi động lại),
  - giới hạn số lần (mỗi giờ, và số lần cô lập mỗi ngày),
  - nhật ký JSON cho MỌI quyết định (làm, chỉ quan sát, bỏ qua và lý do, hoàn tác) để Wazuh đọc.

Tín hiệu đầu vào (file nào có thì đọc file đó):
  /var/log/revshell/revshell.json   reverse shell không file (lab: revshell-watch.sh)
  /var/log/audit/audit.log          auditd key=shell_net: shell/netcat tự kết nối ra ngoài (server thật, --auditd)
  /var/log/yara/yara.json           YARA: webshell / mã độc
  /var/log/mini-soc/decoy.json      file mồi / tài khoản mồi bị đụng tới

Hành động:
  block_ip      chặn IP (vào + ra) bằng iptables, chain MINISOC-RESP
  lock_session  giết tiến trình của user + cho tài khoản hết hạn (chặn cả đăng nhập bằng khoá SSH)
  isolate       cô lập máy: chỉ giữ localhost, manager Wazuh và SSH từ IP quản trị (chain MINISOC-ISOLATE)

Chế độ (MODE): off (mặc định ở production) | observe (chỉ ghi điều sẽ làm) | enforce.

  mini-soc-responder                 chạy daemon
  mini-soc-responder --status        các hành động đang có hiệu lực
  mini-soc-responder --revert-all    hoàn tác ngay mọi hành động (nút khẩn cấp)
  mini-soc-responder --test block_ip 192.0.2.55 [--ttl 30]   thử một hành động (vẫn qua mọi giới hạn)
"""
import argparse
import ipaddress
import json
import os
import pwd
import grp
import re
import signal
import socket
import subprocess
import sys
import time

CONF = os.environ.get("MINI_SOC_RESPONSE_CONF", "/etc/mini-soc/response.conf")
DEFAULTS = {
    "MODE": "off",
    "ACTIONS": "block_ip,lock_session,isolate",
    "BLOCK_TTL": "900",
    "LOCK_TTL": "900",
    "ISOLATE_TTL": "600",
    "MAX_ACTIONS_PER_HOUR": "10",
    "MAX_ISOLATE_PER_DAY": "1",
    "CORRELATE_WINDOW": "600",
    "ISOLATE_MIN_SIGNALS": "2",
    "EXCLUDE_IPS": "",
    "EXCLUDE_USERS": "root",
    "LOCK_ADMINS": "no",
    "ADMIN_IPS_FILE": "/etc/mini-soc/admin-ips",
    "MANAGER_IPS": "",
    "STATE_FILE": "/var/lib/mini-soc/response-state.json",
    "LOG_FILE": "/var/log/mini-soc/response.json",
    "POLL": "2",
}
INPUTS = {
    "revshell": "/var/log/revshell/revshell.json",
    "audit": "/var/log/audit/audit.log",
    "yara": "/var/log/yara/yara.json",
    "decoy": "/var/log/mini-soc/decoy.json",
}


def load_conf():
    c = dict(DEFAULTS)
    try:
        for line in open(CONF, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    for k in DEFAULTS:  # biến môi trường MINISOC_<KEY> ghi đè file (dùng cho kiểm thử)
        if os.environ.get("MINISOC_" + k):
            c[k] = os.environ["MINISOC_" + k]
    c["MODE"] = c["MODE"].lower()
    if c["MODE"] not in ("off", "observe", "enforce"):
        c["MODE"] = "off"
    c["ACTIONS"] = {a.strip() for a in c["ACTIONS"].split(",") if a.strip()}
    return c


C = load_conf()
HOST = socket.gethostname()


def now():
    return time.time()


def iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t or now()))


def log_event(action, target, result, reason="", ttl=None, trigger=None, extra=None):
    """Mỗi quyết định = 1 dòng JSON (Wazuh đọc qua localfile json)."""
    rec = {"timestamp": iso(), "program": "mini-soc-response", "host": HOST,
           "response": {"action": action, "target": str(target), "result": result, "mode": C["MODE"],
                        "reason": reason[:300]}}
    if ttl:
        rec["response"]["ttl"] = int(ttl)
        rec["response"]["expires"] = iso(now() + ttl)
    if trigger:
        rec["response"]["trigger"] = trigger
    if extra:
        rec["response"].update(extra)
    os.makedirs(os.path.dirname(C["LOG_FILE"]), exist_ok=True)
    with open(C["LOG_FILE"], "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"[responder {iso()}] {action} {target}: {result} {reason}", flush=True)


# ─────────────────────────── State (để tự hoàn tác) ───────────────────────────
def load_state():
    try:
        return json.load(open(C["STATE_FILE"]))
    except (OSError, ValueError):
        return {"active": [], "history": []}


def save_state(st):
    os.makedirs(os.path.dirname(C["STATE_FILE"]), exist_ok=True)
    tmp = C["STATE_FILE"] + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.replace(tmp, C["STATE_FILE"])


# ─────────────────────────── Danh sách loại trừ ───────────────────────────
def local_ips():
    ips = {"127.0.0.1", "::1"}
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout
        ips.update(out.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return ips


def manager_ips():
    ips = set(x.strip() for x in C["MANAGER_IPS"].split(",") if x.strip())
    try:
        conf = open("/var/ossec/etc/ossec.conf").read()
        for addr in re.findall(r"<(?:address|endpoint)>\s*([^<\s]+)\s*</(?:address|endpoint)>", conf):
            # Wazuh 5: <endpoint>host[:port][/path]</endpoint> (có thể kèm https://); Wazuh 4: <address>
            addr = re.sub(r"^[a-z]+://", "", addr).split("/")[0]
            addr = addr[1:addr.index("]")] if addr.startswith("[") else addr.rsplit(":", 1)[0] if addr.count(":") == 1 else addr
            try:
                ips.update(i[4][0] for i in socket.getaddrinfo(addr, None))
            except OSError:
                pass
    except OSError:
        pass
    return ips


def excluded_networks(include_local=True):
    """Mạng/IP không bao giờ bị chặn. include_local=False khi cô lập: nếu cho phép "-d <IP của chính máy>"
    thì mọi gói đi vào máy đều lọt, cô lập vô tác dụng."""
    nets = []
    raw = [x for x in C["EXCLUDE_IPS"].replace(" ", ",").split(",") if x]
    try:
        raw += [l.split("#")[0].strip() for l in open(C["ADMIN_IPS_FILE"]) if l.split("#")[0].strip()]
    except OSError:
        pass
    # KHÔNG tự loại trừ mọi phiên SSH đang mở: kẻ tấn công cũng vào bằng SSH. IP quản trị nằm trong
    # ADMIN_IPS_FILE (install-agent.sh tự thêm IP phiên SSH lúc cài) hoặc EXCLUDE_IPS.
    raw += list(manager_ips())
    if include_local:
        raw += list(local_ips())
    for r in raw:
        try:
            nets.append(ipaddress.ip_network(r, strict=False))
        except ValueError:
            pass
    return nets


def ip_excluded(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "không phải địa chỉ IP"
    if a.is_loopback or a.is_unspecified or a.is_multicast:
        return "localhost/đặc biệt"
    for n in excluded_networks():
        if a.version == n.version and a in n:
            return f"nằm trong danh sách loại trừ ({n})"
    return None


def user_excluded(name):
    if not name:
        return "không biết user"
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return "user không tồn tại"
    if name in {u.strip() for u in C["EXCLUDE_USERS"].split(",") if u.strip()} or pw.pw_uid == 0:
        return "user nằm trong danh sách loại trừ"
    if pw.pw_uid < 1000 and name != "www-data":
        return "tài khoản hệ thống"
    if C["LOCK_ADMINS"].lower() != "yes":
        for g in ("sudo", "admin", "wheel"):
            try:
                if name in grp.getgrnam(g).gr_mem:
                    return f"user quản trị (nhóm {g}); bật LOCK_ADMINS=yes nếu muốn khoá cả quản trị"
            except KeyError:
                pass
    return None


# ─────────────────────────── Thực thi ───────────────────────────
def sh(*cmd):
    r = subprocess.run(list(cmd), capture_output=True, text=True, timeout=20)
    return r.returncode, (r.stderr or r.stdout).strip()


def ipt(ip):
    return "ip6tables" if ":" in ip else "iptables"


def ensure_chain(tool, chain, hooks=("INPUT", "OUTPUT")):
    if sh(tool, "-w", "-n", "-L", chain)[0] != 0:
        sh(tool, "-w", "-N", chain)
    for h in hooks:
        if sh(tool, "-w", "-C", h, "-j", chain)[0] != 0:
            sh(tool, "-w", "-I", h, "1", "-j", chain)


def do_block_ip(ip, undo=False):
    t = ipt(ip)
    ensure_chain(t, "MINISOC-RESP")
    op = "-D" if undo else "-A"
    rc1, e1 = sh(t, "-w", op, "MINISOC-RESP", "-s", ip, "-j", "DROP")
    rc2, e2 = sh(t, "-w", op, "MINISOC-RESP", "-d", ip, "-j", "DROP")
    return (rc1 == 0 and rc2 == 0) or undo, e1 or e2


def do_lock_session(user, undo=False):
    if undo:
        rc, e = sh("usermod", "--expiredate", "", user)
        return rc == 0, e
    rc, e = sh("usermod", "--expiredate", "1", user)   # PAM account: chặn cả đăng nhập bằng khoá SSH
    sh("pkill", "-KILL", "-u", user)                  # đóng mọi phiên + tiến trình đang chạy của user
    return rc == 0, e


def do_isolate(_target, undo=False):
    t = "iptables"
    if undo:
        for h in ("INPUT", "OUTPUT"):
            while sh(t, "-w", "-D", h, "-j", "MINISOC-ISOLATE")[0] == 0:
                pass
        sh(t, "-w", "-F", "MINISOC-ISOLATE")
        sh(t, "-w", "-X", "MINISOC-ISOLATE")
        return True, ""
    sh(t, "-w", "-N", "MINISOC-ISOLATE")
    sh(t, "-w", "-F", "MINISOC-ISOLATE")
    rules = [["-i", "lo", "-j", "RETURN"], ["-o", "lo", "-j", "RETURN"]]
    for n in excluded_networks(include_local=False):
        if n.version == 4:
            rules += [["-s", str(n), "-j", "RETURN"], ["-d", str(n), "-j", "RETURN"]]
    rules += [["-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"], ["-j", "DROP"]]
    for r in rules:
        rc, e = sh(t, "-w", "-A", "MINISOC-ISOLATE", *r)
        if rc != 0:
            return False, e
    for h in ("INPUT", "OUTPUT"):
        if sh(t, "-w", "-C", h, "-j", "MINISOC-ISOLATE")[0] != 0:
            sh(t, "-w", "-I", h, "1", "-j", "MINISOC-ISOLATE")
    return True, ""


ACTIONS = {"block_ip": (do_block_ip, "BLOCK_TTL"), "lock_session": (do_lock_session, "LOCK_TTL"),
           "isolate": (do_isolate, "ISOLATE_TTL")}


def respond(st, action, target, reason, trigger=None, ttl=None):
    """Mọi hành động đi qua đây: chế độ, loại trừ, giới hạn, trùng lặp, rồi mới thực thi."""
    fn, ttl_key = ACTIONS[action]
    ttl = int(ttl or C[ttl_key])
    if C["MODE"] == "off":
        return
    if action not in C["ACTIONS"]:
        return log_event(action, target, "skipped", f"hành động {action} không bật (ACTIONS)", trigger=trigger)
    why = ip_excluded(target) if action == "block_ip" else user_excluded(target) if action == "lock_session" else None
    if why:
        return log_event(action, target, "skipped", why, trigger=trigger)
    if any(a["action"] == action and a["target"] == str(target) for a in st["active"]):
        return  # đang có hiệu lực: không lặp lại, không ghi thêm
    t = now()
    st["history"] = [h for h in st["history"] if t - h["t"] < 86400]
    if sum(1 for h in st["history"] if t - h["t"] < 3600) >= int(C["MAX_ACTIONS_PER_HOUR"]):
        return log_event(action, target, "skipped", f"vượt giới hạn {C['MAX_ACTIONS_PER_HOUR']} hành động/giờ",
                         trigger=trigger)
    if action == "isolate" and sum(1 for h in st["history"] if h["action"] == "isolate") >= int(C["MAX_ISOLATE_PER_DAY"]):
        return log_event(action, target, "skipped", f"đã cô lập {C['MAX_ISOLATE_PER_DAY']} lần trong 24 giờ",
                         trigger=trigger)
    if C["MODE"] == "observe":
        st["history"].append({"t": t, "action": action})
        return log_event(action, target, "observe", "chế độ observe: chỉ ghi lại, không thực hiện " + reason,
                         ttl=ttl, trigger=trigger)
    ok, err = fn(target)
    st["history"].append({"t": t, "action": action})
    if ok:
        st["active"].append({"action": action, "target": str(target), "expires": t + ttl, "reason": reason})
        log_event(action, target, "done", reason, ttl=ttl, trigger=trigger)
    else:
        log_event(action, target, "failed", f"{reason} | lỗi: {err}", trigger=trigger)
    save_state(st)


def revert(st, item, why):
    fn, _ = ACTIONS[item["action"]]
    ok, err = fn(item["target"], undo=True)
    log_event(item["action"], item["target"], "reverted" if ok else "revert_failed", why + (f" | {err}" if not ok else ""))


def revert_expired(st, force=False):
    t = now()
    keep = []
    for a in st["active"]:
        if force or a["expires"] <= t:
            revert(st, a, "hoàn tác thủ công (--revert-all)" if force else "hết thời gian TTL, tự hoàn tác")
        else:
            keep.append(a)
    if len(keep) != len(st["active"]):
        st["active"] = keep
        save_state(st)


# ─────────────────────────── Đọc tín hiệu ───────────────────────────
class Tail:
    def __init__(self, path):
        self.path, self.f, self.ino, self.buf = path, None, None, ""

    def lines(self):
        try:
            stt = os.stat(self.path)
        except OSError:
            return []
        if self.f is None or stt.st_ino != self.ino or stt.st_size < self.f.tell():
            if self.f:
                self.f.close()
            first = self.f is None and self.ino is None
            self.f = open(self.path, "r", encoding="utf-8", errors="replace")
            self.ino = stt.st_ino
            if first:
                self.f.seek(0, os.SEEK_END)  # lần đầu: chỉ đọc dòng mới
        data = self.f.read()
        if not data:
            return []
        data = self.buf + data
        out = data.split("\n")
        self.buf = out.pop()
        return out


AUDIT_RE = re.compile(r"msg=audit\(([\d.]+):(\d+)\)")


class AuditReverseShell:
    """Ghép các bản ghi của một sự kiện auditd (SYSCALL + SOCKADDR) có key="shell_net"."""
    def __init__(self):
        self.pending = {}

    def feed(self, line):
        m = AUDIT_RE.search(line)
        if not m:
            return None
        eid = m.group(2)
        ev = self.pending.setdefault(eid, {"t": now()})
        if line.startswith("type=SYSCALL"):
            for k in ("pid", "uid", "auid", "exe", "key", "success"):
                mm = re.search(rf'\b{k}=("?)([^" ]*)\1', line)
                if mm:
                    ev[k] = mm.group(2)
        elif line.startswith("type=PATH") and "path" not in ev:
            mm = re.search(r'name=("?)([^" ]+)\1', line)
            if mm:
                ev["path"] = mm.group(2)
        elif line.startswith("type=SOCKADDR"):
            mm = re.search(r"saddr=([0-9A-Fa-f]+)", line)
            if mm:
                ev["saddr"] = mm.group(1)
        elif line.startswith("type=EOE") or line.startswith("type=PROCTITLE"):
            ev["done"] = True
        for k in [k for k, v in self.pending.items() if now() - v["t"] > 10]:
            del self.pending[k]
        if ev.get("done") and ev.get("key") == "shell_net" and "saddr" in ev:
            del self.pending[eid]
            return ev
        if ev.get("done") and ev.get("key") == "decoy":
            del self.pending[eid]
            return ev
        return None


def parse_saddr(h):
    b = bytes.fromhex(h)
    fam = int.from_bytes(b[0:2], "little")
    if fam == 2 and len(b) >= 8:
        return socket.inet_ntoa(b[4:8]), int.from_bytes(b[2:4], "big")
    if fam == 10 and len(b) >= 24:
        return socket.inet_ntop(socket.AF_INET6, b[8:24]), int.from_bytes(b[2:4], "big")
    return None, None


def user_of_pid(pid):
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
        return pwd.getpwuid(uid).pw_name
    except (OSError, KeyError):
        return None


def uid_name(uid):
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return None


SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "ash", "busybox", "nc", "ncat", "netcat", "nc.openbsd",
          "nc.traditional", "socat", "telnet", "python", "python3", "perl", "php", "ruby"}


def on_signal(st, signals, kind, info):
    """Một tín hiệu tin cậy cao -> hành động. Ghi tín hiệu để tương quan (cô lập)."""
    t = now()
    signals.append({"t": t, "kind": kind})
    signals[:] = [s for s in signals if t - s["t"] < int(C["CORRELATE_WINDOW"])]
    trig = {"signal": kind, **{k: v for k, v in info.items() if v is not None}}
    if kind == "reverse_shell":
        pid, ip, user = info.get("pid"), info.get("dest_ip"), info.get("user")
        if ip:
            respond(st, "block_ip", ip, f"reverse shell tới {ip}:{info.get('dest_port')}", trig)
        if user:
            respond(st, "lock_session", user, f"reverse shell chạy dưới user {user}", trig)
        elif pid and C["MODE"] == "enforce" and "lock_session" in C["ACTIONS"]:
            try:
                os.kill(int(pid), signal.SIGKILL)
                log_event("lock_session", f"pid {pid}", "done", "giết tiến trình reverse shell (không rõ user)", trigger=trig)
            except (OSError, ValueError):
                pass
    elif kind == "decoy":
        # Chỉ chặn IP đã thử đăng nhập bằng tài khoản mồi. IP tải file mồi qua web thì không tự chặn:
        # sau reverse proxy / CDN, IP đó có thể là proxy, chặn là cắt toàn bộ web.
        if info.get("source_ip") and info.get("kind") == "account":
            respond(st, "block_ip", info["source_ip"], "đăng nhập/thử tài khoản mồi", trig)
        # Chỉ khoá user khi biết chắc ai đụng vào (auditd ghi auid). Theo dõi bằng inotify chỉ đoán user,
        # đoán sai thì khoá nhầm người, nên lúc đó chỉ ghi tín hiệu (vẫn tính vào tương quan để cô lập).
        if info.get("user") and info.get("reliable"):
            respond(st, "lock_session", info["user"], f"user {info['user']} đụng vào {info.get('target')}", trig)
    kinds = {s["kind"] for s in signals}
    if len(kinds) >= int(C["ISOLATE_MIN_SIGNALS"]):
        respond(st, "isolate", HOST, f"{len(kinds)} loại tín hiệu nghiêm trọng trong {C['CORRELATE_WINDOW']}s: "
                + ", ".join(sorted(kinds)), {"signals": sorted(kinds)})


def handle_json(st, signals, src, line):
    try:
        d = json.loads(line)
    except ValueError:
        return
    if src == "revshell" and d.get("program") == "revshell":
        r = d.get("revshell", {})
        on_signal(st, signals, "reverse_shell", {"pid": r.get("pid"), "dest_ip": r.get("dest_ip"),
                                                 "dest_port": r.get("dest_port"), "process": r.get("process"),
                                                 "user": r.get("user") or user_of_pid(r.get("pid"))})
    elif src == "yara" and d.get("program") == "yara":
        y = d.get("yara", {})
        if re.search(r"webshell|reverse|malware|eicar", str(y.get("rules", "")), re.I):
            on_signal(st, signals, "malware_file", {"file": y.get("file"), "rules": y.get("rules")})
    elif src == "decoy" and d.get("program") == "mini-soc-decoy":
        x = d.get("decoy", {})
        on_signal(st, signals, "decoy", {"target": x.get("target"), "user": x.get("user"),
                                         "source_ip": x.get("source_ip"), "kind": x.get("kind")})


def daemon():
    if C["MODE"] == "off":
        print("[responder] MODE=off: không làm gì (đặt MODE=observe hoặc enforce trong " + CONF + ")", flush=True)
    st = load_state()
    revert_expired(st)
    tails = {k: Tail(p) for k, p in INPUTS.items()}
    audit = AuditReverseShell()
    signals = []
    print(f"[responder] chế độ {C['MODE']}, hành động {sorted(C['ACTIONS'])}, TTL chặn {C['BLOCK_TTL']}s "
          f"khoá {C['LOCK_TTL']}s cô lập {C['ISOLATE_TTL']}s, tối đa {C['MAX_ACTIONS_PER_HOUR']}/giờ", flush=True)
    while True:
        st = load_state()  # đọc lại: --revert-all / --test chạy ở tiến trình khác có thể đã đổi trạng thái
        for src, tl in tails.items():
            for line in tl.lines():
                if not line:
                    continue
                if src == "audit":
                    ev = audit.feed(line)
                    if ev and ev.get("key") == "decoy":
                        exe = os.path.basename(ev.get("exe", ""))
                        if exe not in ("wazuh-syscheckd", "wazuh-modulesd", "yara", "inotifywait"):
                            user = uid_name(ev.get("auid")) if ev.get("auid") not in (None, "4294967295") else uid_name(ev.get("uid"))
                            on_signal(st, signals, "decoy", {"target": ev.get("path"), "user": user, "process": exe,
                                                             "kind": "file", "reliable": True})
                    elif ev:
                        exe = os.path.basename(ev.get("exe", ""))
                        if exe in SHELLS or re.match(r"python3?(\.\d+)?$", exe):
                            ip, port = parse_saddr(ev["saddr"])
                            if ip and not ipaddress.ip_address(ip).is_loopback:
                                user = uid_name(ev.get("auid")) if ev.get("auid") not in (None, "4294967295") \
                                    else uid_name(ev.get("uid"))
                                on_signal(st, signals, "reverse_shell", {"pid": ev.get("pid"), "dest_ip": ip,
                                                                         "dest_port": port, "process": exe,
                                                                         "user": user})
                else:
                    handle_json(st, signals, src, line)
        revert_expired(st)
        time.sleep(float(C["POLL"]))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--revert-all", action="store_true")
    ap.add_argument("--test", nargs=2, metavar=("ACTION", "TARGET"))
    ap.add_argument("--ttl", type=int)
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("Cần chạy bằng root")
    st = load_state()
    if a.status:
        print(json.dumps({"mode": C["MODE"], "actions": sorted(C["ACTIONS"]),
                          "active": [{**x, "expires": iso(x["expires"])} for x in st["active"]],
                          "last_hour": sum(1 for h in st["history"] if now() - h["t"] < 3600)},
                         ensure_ascii=False, indent=1))
        return
    if a.revert_all:
        revert_expired(st, force=True)
        return
    if a.test:
        action, target = a.test
        if action not in ACTIONS:
            sys.exit(f"Hành động không hợp lệ: {action} ({', '.join(ACTIONS)})")
        respond(st, action, target, "thử bằng --test", {"signal": "manual-test"}, ttl=a.ttl)
        save_state(st)
        return
    daemon()


if __name__ == "__main__":
    main()
