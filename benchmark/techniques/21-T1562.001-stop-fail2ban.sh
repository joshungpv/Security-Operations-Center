# id: T1562.001-stop-fail2ban
# attack: T1562.001
# tactic: defense-evasion
# name: Dừng Fail2Ban (công cụ phòng thủ) rồi khởi động lại
# executor: victim-root
fail2ban-client stop >/dev/null 2>&1; sleep 3; rm -f /var/run/fail2ban/fail2ban.sock; fail2ban-client -x start >/dev/null 2>&1
