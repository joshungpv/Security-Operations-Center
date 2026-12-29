#!/usr/bin/env bash
# mini-SOC – tự kiểm tra đường đi cảnh báo trên một server (chạy bằng root, an toàn):
#   1) thả file kiểm thử EICAR (không độc hại) vào /tmp  -> YARA + FIM
#   2) ghi một dòng "đăng nhập SSH thất bại" giả vào auth.log từ IP tài liệu 192.0.2.123
#   3) ghi một sự kiện Fail2Ban "would_ban" có đánh dấu selftest
# Không chặn IP nào, không sửa cấu hình. Sau 2-3 phút kiểm tra trên máy quản lý:
#   ./scripts/prod/check-agents.sh --selftest <tên-agent>
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Cần chạy bằng root" >&2; exit 1; }
TEST_IP=192.0.2.123
f=/tmp/mini-soc-selftest-$$.txt
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$f"
echo "[selftest] Đã tạo file EICAR $f"
if [ -f /var/log/auth.log ]; then
  printf '%s %s sshd[%s]: Failed password for invalid user mini-soc-selftest from %s port 4242 ssh2\n' \
    "$(date '+%Y-%m-%dT%H:%M:%S.%6N%:z')" "$(hostname -s)" "$$" "$TEST_IP" >> /var/log/auth.log
  echo "[selftest] Đã ghi dòng SSH thất bại giả (IP $TEST_IP) vào /var/log/auth.log"
fi
if [ -d /var/log/fail2ban ]; then
  printf '{"timestamp":"%s","program":"fail2ban","host":"%s","fail2ban":{"jail":"mini-soc-selftest","action":"would_ban","mode":"selftest","ip":"%s","failures":5,"bantime":0}}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$TEST_IP" >> /var/log/fail2ban/fail2ban.json
  echo "[selftest] Đã ghi sự kiện Fail2Ban would_ban (selftest)"
fi
sleep 15
rm -f "$f"
echo "[selftest] Đã xoá file kiểm thử. Trạng thái agent: $(sed -n "s/^status='\(.*\)'/\1/p" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null)"
echo "[selftest] Sau 2-3 phút, trên máy quản lý: ./scripts/prod/check-agents.sh --selftest $(hostname -s)"
