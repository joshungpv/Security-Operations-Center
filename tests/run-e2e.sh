#!/usr/bin/env bash
# Kiểm thử end-to-end: chạy kịch bản tấn công từ container attacker rồi kiểm tra
# Wazuh 5 đã sinh finding tương ứng chưa.
#   ./tests/run-e2e.sh            (dùng compose mặc định ở thư mục gốc repo)
#   COMPOSE="docker compose -f docker-compose.yml -f tests/docker-compose.mock.yml" ./tests/run-e2e.sh
set -uo pipefail
cd "$(dirname "$0")/.."
COMPOSE="${COMPOSE:-docker compose}"
WAIT="${WAIT_SECONDS:-180}"
PASS=$(grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' config/credentials/indexer.env | cut -d= -f2-)
q() { docker exec wazuh.indexer curl -sk -u "admin:$PASS" -H 'Content-Type: application/json' "https://localhost:9200/$1" -d "$2"; }

echo "== Chờ content-init chạy xong và manager nạp nội dung tuỳ chỉnh (space custom)..."
for i in $(seq 1 60); do
  st=$(docker inspect wazuh.content-init --format '{{.State.Status}} {{.State.ExitCode}}' 2>/dev/null)
  if [ "$st" = "exited 0" ] && docker logs wazuh.manager 2>&1 | grep -q "Successfully synchronized space 'custom'"; then
    break
  fi
  sleep 10
done

echo "== Build lại image attacker để lấy kịch bản tấn công mới nhất (tránh chạy image cũ)"
$COMPOSE up -d --build attacker >/dev/null 2>&1 || { echo "   (up --build lỗi, thử build rồi up)"; $COMPOSE build attacker && $COMPOSE up -d attacker; }
sleep 3

START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "== Bỏ chặn IP cũ của attacker (nếu có)"
$COMPOSE exec -T debian13 fail2ban-client unban --all >/dev/null 2>&1 || true

echo "== Chạy kịch bản tấn công (log: tests/last-attack.log)"
$COMPOSE exec -T attacker bash /opt/attacks/run-all.sh > tests/last-attack.log 2>&1

echo "== Chờ ${WAIT}s để detector của Wazuh chạy (chu kỳ 1-2 phút)..."
sleep "$WAIT"

declare -A EXPECT=(
  ["Suricata: quét cổng Nmap"]="MINI-SOC SCAN"
  ["Suricata: brute force SSH"]="MINI-SOC BRUTEFORCE SSH"
  ["Apache/Sigma: user-agent công cụ tấn công"]="Suspicious user-agents related to recon tools"
  ["Apache/Sigma: SQL injection"]="SQL injection strings in URI"
  ["Web: command injection (ký tự shell)"]="MINI-SOC WEB Command injection"
  ["Web: LFI / PHP wrapper"]="MINI-SOC WEB LFI"
  ["Web: Log4Shell JNDI"]="MINI-SOC WEB Log4Shell"
  ["Web: path traversal mã hoá kép"]="MINI-SOC WEB Path traversal (ma hoa kep"
  ["SSH: đăng nhập thất bại"]="Failed authentication attempt"
  ["Fail2Ban: ban IP"]="Fail2Ban - IP bị chặn do brute force"
  ["YARA: file độc hại"]="YARA - file độc hại bị phát hiện và cách ly"
  ["YARA: webshell PHP"]="YARA - webshell PHP trên web server"
  ["FIM: file mới trong web root"]="Wazuh FIM - File created"
  ["Persistence: khóa SSH authorized_keys"]="authorized_keys bị thêm"
  ["Rò rỉ dữ liệu /etc/passwd (egress)"]="MINI-SOC EXFIL"
  ["Kết nối C2 cổng nghi ngờ"]="MINI-SOC C2"
)
fail=0
RES=$(mktemp)
for name in "${!EXPECT[@]}"; do
  pat="${EXPECT[$name]}"
  n=$(q 'wazuh-findings-v5-*/_count' "{\"query\":{\"bool\":{\"filter\":[{\"range\":{\"@timestamp\":{\"gte\":\"$START\"}}},{\"wildcard\":{\"wazuh.rule.title\":{\"value\":\"*$pat*\"}}}]}}}" | sed -n 's/.*"count":\([0-9]*\).*/\1/p')
  if [ "${n:-0}" -gt 0 ]; then st="PASS"; else st="FAIL"; fail=1; fi
  printf '%-6s %6s   %s\n' "$st" "${n:-0}" "$name" >> "$RES"
done
printf '\n%-6s %6s   %s\n' "KQ" "Số" "Kiểm tra (số finding Wazuh sinh ra)"
sort -k3 "$RES"; rm -f "$RES"
echo
echo "== Fail2Ban trên debian13:"
$COMPOSE exec -T debian13 fail2ban-client status sshd | sed -n '/Banned IP/p'
echo "== File đã bị YARA cách ly:"
$COMPOSE exec -T debian13 ls /var/quarantine
if docker ps --format '{{.Names}}' | grep -q '^soc-enricher$'; then
  echo "== soc-enricher (5 dòng cuối):"; docker logs soc-enricher 2>&1 | tail -5
fi
if docker ps --format '{{.Names}}' | grep -q '^mock-services$'; then
  echo
  echo "== Thông báo cảnh báo nghiêm trọng (Telegram / email giả lập)"
  reqs=$(docker exec mock-services wget -qO- http://127.0.0.1:8000/_requests 2>/dev/null)
  tg=$(printf '%s' "$reqs" | grep -o '/telegram/bot[^"]*/sendMessage' | wc -l)
  ml=$(printf '%s' "$reqs" | grep -o '"method": "SMTP"' | wc -l)
  for pair in "Telegram:$tg" "Email:$ml"; do
    n="${pair#*:}"
    if [ "$n" -gt 0 ]; then printf '%-6s %6s   %s\n' "PASS" "$n" "${pair%%:*} nhận tin cho finding critical"
    else printf '%-6s %6s   %s\n' "FAIL" "0" "${pair%%:*} không nhận được tin nào"; fail=1; fi
  done
fi
echo
echo "== (thông tin) Reverse shell fileless — phát hiện tiến trình phụ thuộc thời điểm quét"
rs=$(q 'wazuh-findings-v5-*/_count' "{\"query\":{\"bool\":{\"filter\":[{\"range\":{\"@timestamp\":{\"gte\":\"$START\"}}},{\"wildcard\":{\"wazuh.rule.title\":{\"value\":\"*Reverse shell - tiến trình*\"}}}]}}}" | sed -n 's/.*"count":\([0-9]*\).*/\1/p')
printf '%-6s %6s   %s\n' "INFO" "${rs:-0}" "Reverse shell (watcher /proc; kết nối C2 ra cổng 4444 đã được bắt ở trên)"

echo
echo "== Phân mảnh mạng: attacker KHÔNG được chạm lõi SIEM (mục tiêu của tách mạng)"
for hp in wazuh.indexer:9200 wazuh.manager:55000; do
  h="${hp%:*}"; p="${hp#*:}"
  if $COMPOSE exec -T attacker bash -c "timeout 3 bash -c 'exec 3<>/dev/tcp/$h/$p' 2>/dev/null"; then
    printf '%-6s %6s   %s\n' "FAIL" "-" "attacker chạm được $hp"; fail=1
  else
    printf '%-6s %6s   %s\n' "PASS" "-" "attacker bị chặn khỏi $hp"
  fi
done

echo
echo "== Rào chắn chống lạm dụng"
# 192.0.2.10 thuộc TEST-NET-1 (RFC 5737, không định tuyến được), nên dù rào chắn hỏng cũng không chạm máy thật.
if $COMPOSE exec -T -e TARGET=192.0.2.10 attacker bash /opt/attacks/01-recon.sh >/dev/null 2>&1; then
  printf '%-6s %6s   %s\n' "FAIL" "-" "kịch bản tấn công chạy được với mục tiêu ngoài mạng lab"; fail=1
else
  printf '%-6s %6s   %s\n' "PASS" "-" "kịch bản tấn công từ chối mục tiêu ngoài mạng lab"
fi
open_all=$(docker ps --filter name='^(debian13|wazuh.dashboard|wazuh.manager)$' --format '{{.Ports}}' | grep -c '0\.0\.0\.0:' || true)
if [ "${open_all:-0}" -gt 0 ]; then
  printf '%-6s %6s   %s\n' "WARN" "-" "có cổng lab nghe trên 0.0.0.0 (xem LAB/AGENT/API_BIND_ADDRESS trong .env)"
else
  printf '%-6s %6s   %s\n' "PASS" "-" "cổng lab không mở ra 0.0.0.0"
fi

exit $fail
