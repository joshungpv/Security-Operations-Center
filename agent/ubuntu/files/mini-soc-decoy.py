#!/usr/bin/env python3
"""mini-SOC decoy – file mồi và tài khoản mồi (honeytoken).

Không người dùng hay dịch vụ hợp lệ nào cần đụng vào file mồi hay đăng nhập bằng tài khoản mồi, nên mọi lần
đụng tới đều đáng ngờ, bất kể kẻ tấn công gõ lệnh gì (cat, grep -r, python, tar...): tín hiệu ít báo nhầm và
không phụ thuộc cách viết lệnh.

  mini-soc-decoy --install     tạo file mồi + tài khoản mồi (không bao giờ ghi đè file có sẵn)
  mini-soc-decoy --remove      gỡ mọi thứ --install đã tạo
  mini-soc-decoy --list        liệt kê mồi đang có
  mini-soc-decoy --paths       in đường dẫn file mồi (install-agent.sh dùng để bỏ qua trong FIM, thêm luật auditd)
  mini-soc-decoy               theo dõi (inotify cho file, auth.log cho tài khoản), ghi JSON cho Wazuh

File mồi mặc định (đặt DECOY_FILES để đổi): /root/.aws/credentials, <web root>/.env.backup,
/var/backups/db-root.cnf. Tài khoản mồi mặc định: svc-deploy, backup-adm (tài khoản đã hết hạn, mật khẩu khoá,
shell nologin: không thể đăng nhập thật; mọi lần thử đều bị ghi lại). Nội dung file mồi trỏ tới tài khoản mồi,
để kẻ tấn công dùng "mật khẩu tìm được" là lộ diện.

Sự kiện: /var/log/mini-soc/decoy.json (mỗi dòng một JSON, program=mini-soc-decoy). Với auditd (server thật,
install-agent.sh --auditd --decoys) file mồi còn có luật audit key=decoy cho biết chính xác user và chương trình.
"""
import argparse
import calendar
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time

E = os.environ.get
CONF = E("MINI_SOC_DECOY_CONF", "/etc/mini-soc/decoy.conf")
STATE = E("MINISOC_DECOY_STATE", "/var/lib/mini-soc/decoys.json")
LOG = E("MINISOC_DECOY_LOG", "/var/log/mini-soc/decoy.json")
AUTH_LOG = E("MINISOC_AUTH_LOG", "/var/log/auth.log")
EXECMON = "/var/log/execmon/exec.json"
HOST = socket.gethostname()
MARK = "minisoc-canary"


def conf():
    c = {"DECOY_FILES": "", "DECOY_USERS": "svc-deploy,backup-adm", "WEB_ROOT": "/var/www/html"}
    try:
        for line in open(CONF, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k.strip()] = v.strip().strip('"')
    except OSError:
        pass
    for k in list(c):
        if E("MINISOC_" + k):
            c[k] = E("MINISOC_" + k)
    return c


C = conf()


def default_files():
    files = ["/root/.aws/credentials", "/var/backups/db-root.cnf"]
    if os.path.isdir(C["WEB_ROOT"]):
        files.insert(1, os.path.join(C["WEB_ROOT"], ".env.backup"))
    return files


def decoy_files():
    return [f.strip() for f in C["DECOY_FILES"].split(",") if f.strip()] or default_files()


def decoy_users():
    return [u.strip() for u in C["DECOY_USERS"].split(",") if u.strip()]


def content(path, token, users):
    u = users[0] if users else "svc-deploy"
    fake = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(16))
    pw = secrets.token_urlsafe(12)
    if path.endswith("/credentials"):
        return (f"[default]\naws_access_key_id = AKIA{fake}\naws_secret_access_key = {secrets.token_urlsafe(30)}\n"
                f"# {MARK}:{token}\n")
    if path.endswith(".cnf"):
        return f"[client]\nuser={u}\npassword={pw}\nhost=127.0.0.1\n# {MARK}:{token}\n"
    return (f"APP_ENV=production\nDB_HOST=127.0.0.1\nDB_USERNAME={u}\nDB_PASSWORD={pw}\n"
            f"DEPLOY_SSH_USER={u}\nDEPLOY_SSH_PASSWORD={pw}\n# {MARK}:{token}\n")


def load_state():
    try:
        return json.load(open(STATE))
    except (OSError, ValueError):
        return {"files": [], "users": [], "token": ""}


def save_state(st):
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w") as f:
        json.dump(st, f, indent=1)
    os.chmod(STATE, 0o600)


CONF_TEMPLATE = """# mini-SOC decoy – file mồi / tài khoản mồi. Sửa xong chạy: mini-soc-decoy --remove && mini-soc-decoy --install
# Danh sách file mồi, phân cách bằng dấu phẩy (để trống = mặc định: /root/.aws/credentials, <web root>/.env.backup,
# /var/backups/db-root.cnf). Đặt ngoài các thư mục mà job sao lưu đọc toàn bộ, để tránh báo nhầm.
DECOY_FILES=
DECOY_USERS=svc-deploy,backup-adm
WEB_ROOT=/var/www/html
"""


def install():
    if not os.path.exists(CONF):
        os.makedirs(os.path.dirname(CONF), exist_ok=True)
        with open(CONF, "w") as f:
            f.write(CONF_TEMPLATE)
    st = load_state()
    st["token"] = st.get("token") or secrets.token_hex(8)
    users = decoy_users()
    for u in users:
        try:
            pwd.getpwnam(u)
            if u not in st["users"]:
                print(f"[decoy] bỏ qua tài khoản {u}: đã tồn tại và không do mini-soc tạo")
            continue
        except KeyError:
            pass
        r = subprocess.run(["useradd", "--no-create-home", "--shell", "/usr/sbin/nologin", "--expiredate", "1",
                            "--comment", "deploy service", u], capture_output=True, text=True)
        if r.returncode == 0:
            subprocess.run(["passwd", "-l", u], capture_output=True)
            st["users"].append(u)
            print(f"[decoy] + tài khoản mồi {u} (hết hạn, khoá mật khẩu, nologin)")
        else:
            print(f"[decoy] ! không tạo được {u}: {r.stderr.strip()}")
    for f in decoy_files():
        if os.path.exists(f):
            if f not in st["files"]:
                print(f"[decoy] bỏ qua {f}: file đã có sẵn (không bao giờ ghi đè file thật)")
            continue
        d = os.path.dirname(f)
        made_dir = not os.path.isdir(d)
        os.makedirs(d, exist_ok=True)
        with open(f, "w") as fh:
            fh.write(content(f, st["token"], users))
        if f.startswith("/root/"):
            os.chmod(f, 0o600)
            if made_dir:
                os.chmod(d, 0o700)
        else:
            os.chmod(f, 0o644)
        old = time.time() - 86400 * 200  # trông như file cũ, không phải vừa tạo
        os.utime(f, (old, old))
        st["files"].append(f)
        print(f"[decoy] + file mồi {f}")
    save_state(st)


def remove():
    st = load_state()
    for f in st["files"]:
        try:
            if MARK in open(f).read():
                os.remove(f)
                print(f"[decoy] - {f}")
        except OSError:
            pass
    for u in st["users"]:
        subprocess.run(["userdel", u], capture_output=True)
        print(f"[decoy] - tài khoản {u}")
    try:
        os.remove(STATE)
    except OSError:
        pass


def emit(kind, target, event, user=None, source_ip=None, process=None):
    rec = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "program": "mini-soc-decoy",
           "host": HOST, "decoy": {"kind": kind, "target": target, "event": event}}
    for k, v in (("user", user), ("source_ip", source_ip), ("process", process)):
        if v:
            rec["decoy"][k] = v
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(f"[decoy] {kind} {target} {event} user={user} ip={source_ip} proc={process}", flush=True)


def holders(path):
    """Tiến trình đang mở file (đọc /proc/<pid>/fd, cần root). Lệnh đọc nhanh như cat có thể đã thoát."""
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") == path:
                    comm = open(f"/proc/{pid}/comm").read().strip()
                    if comm in ("inotifywait", "wazuh-syscheckd", "wazuh-modulesd"):
                        break
                    cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
                    return pwd.getpwuid(os.stat(f"/proc/{pid}").st_uid).pw_name, (cmd or comm)[:200]
            except (OSError, KeyError):
                continue
    return None, None


WEB_LOGS = ["/var/log/apache2/access.log", "/var/log/nginx/access.log", "/var/log/httpd/access_log"]


def web_request(path):
    """File mồi trong web root bị tải qua HTTP: lấy IP người gọi từ access log (dòng mới nhất nhắc tới URL)."""
    root = C["WEB_ROOT"].rstrip("/")
    if not path.startswith(root + "/"):
        return None
    url = path[len(root):]
    for lp in WEB_LOGS:
        try:
            with open(lp, "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - 20000))
                lines = f.read().decode(errors="replace").splitlines()[-50:]
        except OSError:
            continue
        for line in reversed(lines):
            if f" {url} " in line or f" {url}?" in line:
                return line.split()[0], line[:200]
    return None


def who_touched(path, window=8):
    """Không có auditd chỉ đoán được: tiến trình còn giữ file, hoặc lệnh gần nhất (execmon/snoopy) nhắc tới
    file hoặc thư mục chứa nó. Không đoán được thì để trống, vì đoán sai còn tệ hơn không biết."""
    user, cmd = holders(path)
    if user:
        return user, cmd
    try:
        with open(EXECMON, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - 200000))
            lines = f.read().decode(errors="replace").splitlines()[-300:]
    except OSError:
        return None, None
    base, parent = os.path.basename(path), os.path.dirname(path)
    pat = re.compile(re.escape(base) + "|" + re.escape(parent) + r"/?(\s|$)")
    for line in reversed(lines):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        try:
            ts = calendar.timegm(time.strptime(d.get("timestamp", ""), "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            continue
        if time.time() - ts > window:
            break  # quá cũ: lệnh này không phải là lần đọc vừa rồi
        cmd = (d.get("process") or {}).get("command_line") or ""
        if pat.search(cmd) and "mini-soc-decoy" not in cmd and not cmd.startswith("inotifywait"):
            return (d.get("user") or {}).get("name"), cmd[:200]
    return None, None


AUTH_RE = None


def auth_match(line, users):
    global AUTH_RE
    if AUTH_RE is None:
        u = "|".join(re.escape(x) for x in users)
        AUTH_RE = re.compile(rf"(?:for (?:invalid user )?|user[= ]|to |\(to )({u})\b.*?(?:from ([0-9a-fA-F:.]+))?", re.I)
    if "sshd" not in line and "su" not in line and "sudo" not in line and "login" not in line:
        return None
    m = AUTH_RE.search(line)
    if not m:
        return None
    ip = m.group(2)
    if not ip:
        mm = re.search(r"(?:from|rhost=)\s*([0-9a-fA-F:.]+)", line)
        ip = mm.group(1) if mm else None
    return m.group(1), ip


def watch():
    st = load_state()
    files = [f for f in st["files"] if os.path.exists(f)]
    users = st["users"] or decoy_users()
    if not files and not st["users"]:
        sys.exit("[decoy] chưa có mồi nào: chạy --install trước")
    if not shutil.which("inotifywait"):
        sys.exit("[decoy] thiếu inotifywait (apt install inotify-tools)")
    print(f"[decoy] theo dõi {len(files)} file mồi, tài khoản mồi: {', '.join(users)}", flush=True)
    cmd = ["inotifywait", "-m", "-q", "--format", "%e|%w", "-e", "open,access,modify,attrib,delete_self,move_self"] + files
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, bufsize=1)
    os.set_blocking(p.stdout.fileno(), False)
    auth = open(AUTH_LOG, errors="replace") if os.path.exists(AUTH_LOG) else None
    if auth:
        auth.seek(0, os.SEEK_END)
    last = {}
    while True:
        busy = False
        try:
            line = p.stdout.readline()
        except (IOError, ValueError):
            line = ""
        if line:
            busy = True
            ev, path = line.strip().split("|", 1)
            t = time.time()
            if t - last.get(path, 0) > 20:  # gom các sự kiện của một lần đọc
                last[path] = t
                time.sleep(0.2)  # chờ web server ghi access log
                web = web_request(path)
                if web:
                    emit("file", path, "http_get", user="www-data", source_ip=web[0], process=web[1])
                else:
                    user, proc = who_touched(path)
                    emit("file", path, ev.split(",")[0].lower(), user=user, process=proc)
        if auth:
            al = auth.readline()
            if al:
                busy = True
                m = auth_match(al, users)
                # một lần thử SSH sinh 2-3 dòng log: chỉ báo một lần mỗi (tài khoản, IP) trong 60s
                if m and time.time() - last.get(("acct", m[0], m[1] or ""), 0) > 60 \
                        and not (m[1] is None and time.time() - last.get(("acct", m[0]), 0) < 60):
                    last[("acct", m[0], m[1] or "")] = last[("acct", m[0])] = time.time()
                    emit("account", m[0], "login_attempt", user=m[0], source_ip=m[1], process=al.strip()[-200:])
            elif os.path.exists(AUTH_LOG) and os.stat(AUTH_LOG).st_size < auth.tell():
                auth = open(AUTH_LOG, errors="replace")  # logrotate / truncate
        if p.poll() is not None:
            sys.exit("[decoy] inotifywait dừng (file mồi bị xoá?)")
        if not busy:
            time.sleep(0.5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--install", action="store_true")
    ap.add_argument("--remove", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--paths", action="store_true", help="in các đường dẫn file mồi (đang có hoặc sẽ tạo)")
    a = ap.parse_args()
    if a.paths:
        return print("\n".join(load_state()["files"] or decoy_files()))
    if os.geteuid() != 0:
        sys.exit("Cần chạy bằng root")
    if a.install:
        return install()
    if a.remove:
        return remove()
    if a.list:
        st = load_state()
        return print(json.dumps({"files": st["files"], "users": st["users"]}, ensure_ascii=False, indent=1))
    watch()


if __name__ == "__main__":
    main()
