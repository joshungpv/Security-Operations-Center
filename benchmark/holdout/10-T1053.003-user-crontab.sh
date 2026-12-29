# id: H-T1053.003-user-crontab
# attack: T1053.003
# tactic: persistence
# name: Cron job ghi bằng /etc/crontab (không dùng /etc/cron.d)
# executor: victim-root
echo "*/10 * * * * root /bin/sh -c 'id > /dev/null'" >> /etc/crontab
