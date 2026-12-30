# id: benign-prod-admin-maintenance
# name: Quản trị viên bảo trì: liệt kê gói, sao lưu web root, xem log, kiểm tra dịch vụ
# executor: victim-root
dpkg -l | wc -l >/dev/null
tar czf /var/backups/mini-soc-bench-www-$(date +%s).tgz /var/www/html 2>/dev/null
tail -n 50 /var/log/syslog >/dev/null 2>&1; df -h >/dev/null; free -m >/dev/null
ss -tlnp >/dev/null; ps aux --sort=-%mem | head -5 >/dev/null
