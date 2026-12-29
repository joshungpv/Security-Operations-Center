# id: T1552.001-cred-hunt
# attack: T1552.001
# tactic: credential-access
# name: Lục tìm mật khẩu trong file cấu hình
# executor: victim-user
grep -rIil 'password\|passwd\|secret' /etc /var/www /home 2>/dev/null | head -50
