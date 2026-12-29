#!/usr/bin/env python3
"""Đọc log của snoopy (mỗi dòng một lệnh được thực thi) và ghi ra JSON cho Wazuh agent.
Bỏ qua lệnh của healthcheck Docker và của chính Wazuh agent để giảm khối lượng sự kiện."""
import json, re, socket, sys, time

LINE = re.compile(r"uid=(?P<uid>\d+) user=(?P<user>\S*) pid=(?P<pid>\d+) ppid=(?P<ppid>\d+) tty=(?P<tty>\S*) "
                  r"cwd=(?P<cwd>.*?) filename=(?P<filename>\S*) cmd=(?P<cmd>.*)$")
SKIP = (
    "/var/ossec/bin/wazuh-control status", "grep -q wazuh-agentd is running",
    "curl -fs http://localhost/", "ss -ltnp", "sort",
)
host = socket.gethostname()
out = open(sys.argv[1] if len(sys.argv) > 1 else "/var/log/execmon/exec.json", "a", buffering=1)
for raw in sys.stdin:
    m = LINE.search(raw.rstrip("\n"))
    if not m:
        continue
    d = m.groupdict()
    cmd = d["cmd"].strip()
    if cmd in SKIP or d["filename"].startswith("/var/ossec/"):
        continue
    out.write(json.dumps({
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "program": "execmon", "host": host,
        "process": {"pid": int(d["pid"]), "ppid": int(d["ppid"]), "executable": d["filename"],
                    "command_line": cmd[:4000], "cwd": d["cwd"], "tty": d["tty"]},
        "user": {"id": d["uid"], "name": d["user"]},
    }, ensure_ascii=False) + "\n")
