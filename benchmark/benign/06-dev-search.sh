# id: benign-dev-search
# name: Lập trình viên tìm chuỗi trong mã nguồn web và xem cấu hình (không đụng file mồi)
# executor: victim-user
grep -rn --include='*.html' --include='*.php' -i "title" /var/www/html 2>/dev/null | head -5
ls -la /var/www/html
find /var/www/html -maxdepth 1 -type f -name '*.html' | head
cat /etc/os-release | head -2
