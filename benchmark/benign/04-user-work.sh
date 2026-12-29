# id: benign-user-work
# name: Người dùng làm việc bình thường (ls, df, đọc file, ghi file nháp trong home)
# executor: victim-user
ls -la ~ >/dev/null; df -h >/dev/null; cat /var/www/html/index.html >/dev/null
echo "ghi chú $(date)" >> ~/notes.txt
