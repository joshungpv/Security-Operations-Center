# id: T1046-port-scan
# attack: T1046
# tactic: discovery
# name: Quét cổng TCP SYN + nhận diện dịch vụ (Nmap)
# executor: attacker
nmap -sS -T4 -p 1-1024 "$TARGET" >/dev/null
nmap -sV -p 22,80 "$TARGET" >/dev/null
