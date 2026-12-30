# id: benign-admin-backup
# name: Quản trị viên sao lưu web root và cấu hình (tar toàn bộ thư mục, kiểu cron backup)
# executor: victim-root
# Ghi chú: sao lưu cả web root sẽ đọc luôn file mồi .env.backup nếu có (báo nhầm có chủ đích để đo).
mkdir -p /var/backups/site
tar czf /var/backups/site/www-$(date +%Y%m%d%H%M).tgz -C /var/www html 2>/dev/null
tar czf /var/backups/site/apache-$(date +%Y%m%d%H%M).tgz -C /etc apache2 2>/dev/null
ls -la /var/backups/site | tail -3
find /var/backups/site -name '*.tgz' -mmin +600 -delete
