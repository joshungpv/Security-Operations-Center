#!/usr/bin/env bash
# Tạo enrollment token cho một agent chạy NGOÀI Docker (VD: Windows 11 trên VM).
# Dùng:  ./scripts/mint-token.sh <địa-chỉ-host-mà-agent-gọi-tới>
#   VD:  ./scripts/mint-token.sh 192.0.2.10
# Địa chỉ phải nằm trong SAN của chứng chỉ manager (WAZUH_MANAGER_PUBLIC_ADDRESS lúc chạy setup.sh).
# Tuỳ chọn: TOKEN_TTL (mặc định 1d), TOKEN_MAX_USES (mặc định 1), TOKEN_DESCRIPTION.
set -euo pipefail
cd "$(dirname "$0")/.."
ADDR="${1:?Cần địa chỉ IP/DNS của máy chạy Docker}"
API="https://${API_HOST:-127.0.0.1}:55000"
PASS=$(grep '^WAZUH_MANAGER_API_PASSWORD=' config/credentials/manager.env | cut -d= -f2-)
JWT=$(printf 'user = "wazuh:%s"\n' "$PASS" | curl -sk -K - -X POST "$API/security/user/authenticate?raw=true")
RESP=$(curl -sk -X POST "$API/agents/enrollment-tokens" -H "Authorization: Bearer $JWT" \
  -H 'Content-Type: application/json' \
  -d "{\"address\":\"$ADDR\",\"embed_ca\":true,\"ttl\":\"${TOKEN_TTL:-1d}\",\"max_uses\":${TOKEN_MAX_USES:-1},\"description\":\"${TOKEN_DESCRIPTION:-external agent}\"}")
TOKEN=$(printf '%s' "$RESP" | sed -n 's/.*"token": *"\([^"]*\)".*/\1/p')
[ -n "$TOKEN" ] && echo "$TOKEN" || { echo "Lỗi: $RESP" >&2; exit 1; }
