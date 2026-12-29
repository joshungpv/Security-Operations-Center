# id: H-T1003.008-shadow-indirect
# attack: T1003.008
# tactic: credential-access
# name: Đọc shadow gián tiếp (cd /etc rồi đọc file tên shadow)
# executor: victim-root
cd /etc && head -c 4096 shadow > /dev/null
