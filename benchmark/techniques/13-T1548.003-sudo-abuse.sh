# id: T1548.003-sudo-abuse
# attack: T1548.003
# tactic: privilege-escalation
# name: Đoán mật khẩu sudo (3 lần sai)
# executor: victim-user
for p in 123456 password letmein; do echo "$p" | sudo -S -k id 2>/dev/null; done; true
