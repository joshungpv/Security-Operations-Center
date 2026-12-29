# id: benign-admin-ssh
# name: Quản trị viên đăng nhập SSH đúng mật khẩu 3 lần (1 lần gõ sai trước đó)
# executor: benign-client
o="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10"
sshpass -p 'Summer2026' ssh $o "victim@$TARGET" true 2>/dev/null || true
for i in 1 2 3; do sshpass -p "$VICTIM_PASSWORD" ssh $o "victim@$TARGET" 'uptime; df -h /' >/dev/null; sleep 2; done
