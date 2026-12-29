# id: T1595.002-vuln-scan
# attack: T1595.002
# tactic: reconnaissance
# name: Quét lỗ hổng web bằng Nikto (giới hạn 40 giây)
# executor: attacker
timeout 45 nikto -h "http://$TARGET" -Tuning 1234 -maxtime 40s -nointeractive >/dev/null 2>&1 || true
