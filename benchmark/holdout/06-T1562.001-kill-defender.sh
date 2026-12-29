# id: H-T1562.001-kill-defender
# attack: T1562.001
# tactic: defense-evasion
# name: Giết tiến trình Fail2Ban bằng kill theo PID rồi chạy lại
# executor: victim-root
kill "$(cat /var/run/fail2ban/fail2ban.pid 2>/dev/null)" 2>/dev/null; sleep 3; rm -f /var/run/fail2ban/fail2ban.sock; fail2ban-client -x start >/dev/null 2>&1; true
