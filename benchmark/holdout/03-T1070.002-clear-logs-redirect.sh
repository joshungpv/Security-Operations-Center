# id: H-T1070.002-clear-logs-redirect
# attack: T1070.002
# tactic: defense-evasion
# name: Xoá log bằng chuyển hướng của shell (không gọi truncate/rm)
# executor: victim-root
: > /var/log/apache2/access.log; cat /dev/null > /var/log/auth.log
