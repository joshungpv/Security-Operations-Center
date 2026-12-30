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
echo "== Phản ứng tự động có giới hạn (mini-soc-responder: bật enforce, TTL 45s, rồi trả về chế độ cũ)"
LABP=$(grep -s '^SOC_LAB_NET_PREFIX=' .env | cut -d= -f2-); LABP=${LABP:-172.30.30}
AGP=$(grep -s '^SOC_AGENT_NET_PREFIX=' .env | cut -d= -f2-); AGP=${AGP:-172.30.20}
ATK_IP="$LABP.100"; MGR_IP="$AGP.10"
RSTART=$(date -u +%Y-%m-%dT%H:%M:%SZ)
resp() { $COMPOSE exec -T debian13 bash -c "$1"; }
restart_responder() {  # $1 = chế độ, còn lại: biến MINISOC_* thêm
  local mode="$1"; shift
  # -x: chỉ khớp đúng tiến trình daemon, không khớp chính lệnh bash -c này
  resp "pkill -x -f 'python3 /usr/local/sbin/mini-soc-responder'; sleep 1; env MINISOC_MODE=$mode $* setsid nohup python3 /usr/local/sbin/mini-soc-responder >> /var/log/mini-soc/responder.log 2>&1 < /dev/null &"
  sleep 2
  resp "pgrep -x -f 'python3 /usr/local/sbin/mini-soc-responder' >/dev/null" || echo "WARN responder không khởi động lại được"
}
rcheck() { if eval "$2"; then printf '%-6s %6s   %s\n' "PASS" "-" "$1"; else printf '%-6s %6s   %s\n' "FAIL" "-" "$1"; fail=1; fi; }
resp "python3 /usr/local/sbin/mini-soc-responder --revert-all >/dev/null 2>&1; rm -f /var/lib/mini-soc/response-state.json"
restart_responder enforce MINISOC_BLOCK_TTL=45 MINISOC_LOCK_TTL=45 MINISOC_ISOLATE_TTL=45 MINISOC_ISOLATE_MIN_SIGNALS=9
$COMPOSE exec -T debian13 fail2ban-client unban --all >/dev/null 2>&1 || true
sleep 3
$COMPOSE exec -T attacker bash /opt/attacks/06-reverse-shell.sh >> tests/last-attack.log 2>&1
rcheck "reverse shell -> chặn IP attacker $ATK_IP" "resp 'iptables -S MINISOC-RESP' 2>/dev/null | grep -q -- '-s $ATK_IP/32'"
rcheck "attacker không còn tới được web của debian13" "! $COMPOSE exec -T attacker curl -s -m 4 -o /dev/null http://debian13/"
rcheck "reverse shell -> khoá phiên user victim (tài khoản hết hạn)" "resp 'chage -l victim' | grep -q 'Account expires.*1970'"
resp "MINISOC_MODE=enforce python3 /usr/local/sbin/mini-soc-responder --test block_ip $MGR_IP" >/dev/null 2>&1
rcheck "loại trừ: không chặn IP manager $MGR_IP" "resp 'tail -n 20 /var/log/mini-soc/response.json' | grep -q '\"target\": \"$MGR_IP\", \"result\": \"skipped\"'"
echo "   ... chờ TTL 45s để responder tự hoàn tác"
sleep 50
rcheck "tự hoàn tác: attacker tới lại được web" "$COMPOSE exec -T attacker curl -s -m 4 -o /dev/null http://debian13/"
rcheck "tự hoàn tác: tài khoản victim mở lại" "resp 'chage -l victim' | grep -q 'Account expires.*never'"
resp "MINISOC_MODE=enforce python3 /usr/local/sbin/mini-soc-responder --test isolate debian13 --ttl 25" >/dev/null 2>&1
rcheck "cô lập: attacker bị cắt khỏi debian13" "! $COMPOSE exec -T attacker curl -s -m 4 -o /dev/null http://debian13/"
rcheck "cô lập: agent vẫn tới được manager (loại trừ)" "resp 'timeout 3 bash -c \"exec 3<>/dev/tcp/wazuh.manager/1514\"' 2>/dev/null"
sleep 30
rcheck "cô lập tự gỡ sau TTL" "$COMPOSE exec -T attacker curl -s -m 4 -o /dev/null http://debian13/"
restart_responder "${LAB_RESPONSE_MODE:-observe}"
echo "   ... chờ 120s để finding của responder vào indexer"
sleep 120
for pat in "Phản ứng tự động - đã chặn IP" "Phản ứng tự động - đã khoá phiên user" "Phản ứng tự động - đã cô lập máy" "Phản ứng tự động - đã hoàn tác"; do
  n=$(q 'wazuh-findings-v5-*/_count' "{\"query\":{\"bool\":{\"filter\":[{\"range\":{\"@timestamp\":{\"gte\":\"$RSTART\"}}},{\"match_phrase\":{\"wazuh.rule.title\":\"$pat\"}}]}}}" | sed -n 's/.*"count":\([0-9]*\).*/\1/p')
  if [ "${n:-0}" -gt 0 ]; then printf '%-6s %6s   %s\n' "PASS" "$n" "finding: $pat"; else printf '%-6s %6s   %s\n' "FAIL" "0" "finding: $pat"; fail=1; fi
done

echo
echo "== File mồi + tài khoản mồi (mini-soc-decoy)"
if resp "test -f /var/lib/mini-soc/decoys.json"; then
  DSTART=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  $COMPOSE exec -T debian13 fail2ban-client unban --all >/dev/null 2>&1 || true
  VP=$(grep -s '^VICTIM_PASSWORD=' .env | cut -d= -f2-)
  # 1) user victim lục mật khẩu trong /var/backups (mồi db-root.cnf), 2) tải .env.backup qua web, 3) dùng tài khoản mồi
  $COMPOSE exec -T -e P="$VP" attacker sh -c 'sshpass -p "$P" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null victim@$TARGET "grep -ri password /var/backups" >/dev/null 2>&1'
  $COMPOSE exec -T attacker curl -s -m 4 -o /dev/null "http://debian13/.env.backup"
  $COMPOSE exec -T attacker sh -c 'sshpass -p wrong-password ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password svc-deploy@$TARGET true >/dev/null 2>&1'
  sleep 5
  rcheck "đọc file mồi -> ghi nhận user victim" "resp 'cat /var/log/mini-soc/decoy.json' | grep -q '\"target\": \"/var/backups/db-root.cnf\".*\"user\": \"victim\"'"
  rcheck "tải file mồi qua web -> ghi nhận IP attacker" "resp 'cat /var/log/mini-soc/decoy.json' | grep -q '\"event\": \"http_get\".*\"source_ip\": \"$ATK_IP\"'"
  rcheck "thử tài khoản mồi -> responder đề xuất chặn IP attacker" "resp 'tail -n 30 /var/log/mini-soc/response.json' | grep -q '\"block_ip\", \"target\": \"$ATK_IP\".*\"signal\": \"decoy\"'"
  echo "   ... chờ ${WAIT}s để finding vào indexer"
  sleep "$WAIT"
  for pat in "Mồi - file mồi bị mở hoặc đọc" "Mồi - đăng nhập bằng tài khoản mồi"; do
    n=$(q 'wazuh-findings-v5-*/_count' "{\"query\":{\"bool\":{\"filter\":[{\"range\":{\"@timestamp\":{\"gte\":\"$DSTART\"}}},{\"match_phrase\":{\"wazuh.rule.title\":\"$pat\"}}]}}}" | sed -n 's/.*"count":\([0-9]*\).*/\1/p')
    if [ "${n:-0}" -gt 0 ]; then printf '%-6s %6s   %s\n' "PASS" "$n" "finding: $pat"; else printf '%-6s %6s   %s\n' "FAIL" "0" "finding: $pat"; fail=1; fi
  done
  $COMPOSE exec -T debian13 fail2ban-client unban --all >/dev/null 2>&1 || true
else
  echo "SKIP   -   mồi chưa bật (LAB_DECOYS=no)"
fi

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
