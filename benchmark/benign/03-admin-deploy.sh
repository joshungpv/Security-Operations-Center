# id: benign-admin-deploy
# name: Quản trị viên cập nhật trang web (sửa 1 file HTML trong web root)
# executor: victim-root
sed -i "s|</body>|<!-- deploy $(date +%s) --></body>|" /var/www/html/index.html
