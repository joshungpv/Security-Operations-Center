#!/bin/bash
# Service one-shot: lấy JWT của Wazuh API rồi tạo enrollment token cho agent,
# ghi ra /enroll/token để container debian13 tự đăng ký (Wazuh 5 không còn
# đăng ký bằng mật khẩu authd).
set -euo pipefail
OUT=/enroll/token
API="https://${WAZUH_API_HOST:-wazuh.manager}:55000"
ADDR="${WAZUH_ENROLL_ADDRESS:-wazuh.manager}"

PASS=$(grep '^WAZUH_MANAGER_API_PASSWORD=' /run/secrets/wazuh-credentials | cut -d= -f2-)
for i in $(seq 1 60); do
  JWT=$(printf 'user = "wazuh:%s"\n' "$PASS" | curl -sk -K - -X POST "$API/security/user/authenticate?raw=true" || true)
  [ -n "$JWT" ] && [ "${JWT#\{}" = "$JWT" ] && break
  echo "[enroll] chờ Wazuh API ($i)..."; sleep 5
done
RESP=$(curl -sk -X POST "$API/agents/enrollment-tokens" \
  -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' \
  -d "{\"address\":\"$ADDR\",\"embed_ca\":true,\"ttl\":\"1d\",\"description\":\"mini-soc docker endpoints\"}")
TOKEN=$(printf '%s' "$RESP" | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
if [ -z "$TOKEN" ]; then echo "[enroll] Lỗi tạo token: $RESP"; exit 1; fi
umask 077; printf '%s' "$TOKEN" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
echo "[enroll] Đã ghi enrollment token vào $OUT"
