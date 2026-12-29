#!/bin/bash
# Chạy toàn bộ kịch bản tấn công theo thứ tự kill chain.
DIR="$(dirname "$0")"
for s in 01-recon.sh 02-web-scan.sh 03-malware-drop.sh 04-ssh-bruteforce.sh; do
  bash "$DIR/$s"; sleep 5
done
