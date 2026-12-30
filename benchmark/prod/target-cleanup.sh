#!/usr/bin/env bash
# Dọn dấu vết các kỹ thuật benchmark trên MÁY THỬ (chạy bằng root). --all: gỡ cả user benchmark,
# lệnh bọc và quy tắc sudo do target-setup.sh tạo.
set +e
U="${BENCH_USER:-minisoc-bench}"
H="/home/$U"
userdel -r svc-backup 2>/dev/null
rm -f /etc/cron.d/sysupdate /etc/systemd/system/dbus-helper.service /etc/systemd/system/multi-user.target.wants/dbus-helper.service
rm -f /var/tmp/.sysd /tmp/.cache-update /var/www/html/uploads/*.php /var/www/html/uploads/*.phtml /dev/shm/.x11-lock /dev/shm/.s
sed -i '/^sysbackup:/d' /etc/passwd /etc/shadow
sed -i "/id > \/dev\/null/d" /etc/crontab
[ -d "$H" ] && {
  sed -i '/bench@attacker/d' "$H/.ssh/authorized_keys" 2>/dev/null
  sed -i '/8000\/x | bash/d' "$H/.bashrc" 2>/dev/null
  rm -f "$H/.bash_history" "$H/notes.txt" "$H/devtool.py"
}
rm -rf /var/www/html/docs && mkdir -p /var/www/html/docs
for i in 1 2 3 4 5; do printf 'Báo cáo nội bộ số %s\n%s\n' "$i" "$(seq 1 50)" > /var/www/html/docs/report-$i.txt; done
chmod -R a+rX /var/www/html/docs
rm -f /var/backups/mini-soc-bench-*.tgz
if [ "${1:-}" = "--all" ]; then
  rm -f /etc/sudoers.d/minisoc-bench /usr/local/sbin/minisoc-bench-root /usr/local/sbin/minisoc-bench-www
  pkill -u "$U" 2>/dev/null; sleep 1; userdel -r "$U" 2>/dev/null
  rm -rf /var/www/html/docs
fi
exit 0
