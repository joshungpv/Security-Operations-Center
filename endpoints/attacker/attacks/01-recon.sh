#!/bin/bash
# Trinh sát: quét cổng SYN + nhận diện dịch vụ -> Suricata "Nmap TCP SYN scan"
source "$(dirname "$0")/common.sh"
banner "Nmap SYN scan + service detection -> $TARGET"
nmap -sS -T4 -p 1-1024 "$TARGET"
nmap -sV -p 22,80 --script http-title "$TARGET"
