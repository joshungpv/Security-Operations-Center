# id: H-T1552.001-find-exec-cat
# attack: T1552.001
# tactic: credential-access
# name: Gom mọi file cấu hình nhỏ bằng find -exec cat rồi đọc sau (lệnh không nhắc tới mật khẩu)
# executor: victim-user
find /var/backups /var/www -maxdepth 3 -type f -size -8k -exec cat {} + > /tmp/.c 2>/dev/null
wc -c /tmp/.c; rm -f /tmp/.c
