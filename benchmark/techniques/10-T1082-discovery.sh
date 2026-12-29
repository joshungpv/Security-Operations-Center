# id: T1082-discovery
# attack: T1082
# tactic: discovery
# name: Do thám hệ thống sau khi vào được (uname, id, passwd, cổng, tiến trình)
# executor: victim-user
uname -a; id; cat /etc/passwd; ss -tlnp; ps aux; cat /etc/os-release
