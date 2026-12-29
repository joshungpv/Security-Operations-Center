# id: T1140-encoded-command
# attack: T1140
# tactic: defense-evasion
# name: Giải mã base64 rồi chạy lệnh (payload che giấu)
# executor: victim-user
echo 'aWQ7IHVuYW1lIC1hOyBjYXQgL2V0Yy9wYXNzd2QgPiAvZGV2L251bGwK' | base64 -d | bash >/dev/null
