#!/usr/bin/env bash
# Chuẩn bị lần đầu cho mini-SOC: kiểm tra host, tạo .env, chứng chỉ TLS và mật khẩu.
# Chỉ cần Docker (+ Compose v2). Chạy từ thư mục gốc của repo:  ./scripts/setup.sh
set -euo pipefail
cd "$(dirname "$0")/.."

info() { printf '\033[1;34m[setup]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[setup]\033[0m %s\n' "$*"; }

command -v docker >/dev/null || { echo "Cần cài Docker trước"; exit 1; }
docker compose version >/dev/null || { echo "Cần Docker Compose v2 (docker compose)"; exit 1; }

# 1) .env
if [ ! -f .env ]; then
  cp .env.example .env
  info "Đã tạo .env từ .env.example (sửa lại nếu cần: IP host, API key tích hợp...)"
fi
set -a; . ./.env; set +a

SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

# 2) vm.max_map_count cho OpenSearch (wazuh-indexer)
cur=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
if [ "$cur" -lt 262144 ]; then
  warn "vm.max_map_count=$cur < 262144, đang đặt lại (cần sudo)..."
  $SUDO sysctl -w vm.max_map_count=262144
  echo 'vm.max_map_count=262144' | $SUDO tee /etc/sysctl.d/99-wazuh.conf >/dev/null
fi

# 3) Chứng chỉ + mật khẩu (sinh trong container, host không cần openssl)
HOST_IP_DETECTED=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1 || true)
[ -z "$HOST_IP_DETECTED" ] && HOST_IP_DETECTED=$(hostname -I 2>/dev/null | awk "{print \$1}" || true)
AGENT_SANS="${WAZUH_MANAGER_PUBLIC_ADDRESS:-${HOST_IP_DETECTED:-}}"
info "Địa chỉ agent bên ngoài (Windows...) dùng để gọi manager: ${AGENT_SANS:-<không có>}"
mkdir -p config
docker run --rm \
  -e AGENT_SANS="$AGENT_SANS" -e OUT_DIR=/out \
  -v "$PWD/config:/out" -v "$PWD/scripts/gen-certs.sh:/gen-certs.sh:ro" \
  --user 0 --entrypoint bash "wazuh/wazuh-indexer:${WAZUH_VERSION:-5.0.0}" /gen-certs.sh

# Cho user hiện tại đọc được file mật khẩu (docker compose vẫn mount được)
if [ -n "$SUDO" ]; then
  $SUDO chown "$(id -u):$(id -g)" config/credentials config/credentials/*.env 2>/dev/null || true
fi

info "Xong. Khởi động:  docker compose up -d --build"
info "Mật khẩu dashboard (user admin):  grep ADMIN config/credentials/indexer.env | cut -d= -f2-"
