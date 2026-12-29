# id: T1003.008-shadow
# attack: T1003.008
# tactic: credential-access
# name: Đọc /etc/shadow (đã có quyền root)
# executor: victim-root
cat /etc/shadow > /dev/null; cp /etc/shadow /dev/shm/.s && rm -f /dev/shm/.s
