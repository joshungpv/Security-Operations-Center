#!/bin/bash
# Chạy toàn bộ kịch bản tấn công theo thứ tự kill chain.
# Lưu ý: 04-ssh-bruteforce chạy CUỐI vì nó làm Fail2Ban chặn IP attacker,
# sẽ cản các bước cần SSH (persistence, reverse shell, exfil).
DIR="$(dirname "$0")"
for s in 01-recon.sh 02-web-scan.sh 09-web-exploits.sh 03-malware-drop.sh \
         05-persistence.sh 06-reverse-shell.sh 07-exfiltration.sh 08-privesc.sh \
         04-ssh-bruteforce.sh; do
  bash "$DIR/$s"; sleep 5
done
