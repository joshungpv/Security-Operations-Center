#!/usr/bin/env bash
# Chuẩn bị máy quản lý cho chế độ PRODUCTION (giám sát server Ubuntu thật).
# Chạy trên máy quản lý (Ubuntu 22.04/24.04/26.04, đã cài Docker), từ thư mục gốc repo:
#   ./scripts/prod/setup-manager.sh --address soc.example.com,203.0.113.10
# --lite: chế độ nhẹ cho MỘT VPS 2-4 GB RAM (heap indexer 512m, không chạy dashboard). Xem docs/production.
# --address: mọi IP/tên miền mà server của bạn dùng để gọi tới máy này (cũng có thể
#            đặt sẵn WAZUH_MANAGER_PUBLIC_ADDRESS trong .env.prod).
# --renew-manager-cert: cấp lại chứng chỉ manager (cùng CA) sau khi đổi/thêm địa chỉ, rồi
#            khởi động lại manager. Agent đã đăng ký vẫn tin chứng chỉ mới vì cùng CA.
set -euo pipefail
cd "$(dirname "$0")/../.."

info() { printf '\033[1;34m[setup-manager]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[setup-manager]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[setup-manager]\033[0m %s\n' "$*" >&2; exit 1; }

ADDR_ARG=""; RENEW=0; LITE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --address) ADDR_ARG="${2:?}"; shift 2 ;;
    --renew-manager-cert) RENEW=1; shift ;;
    --lite) LITE=1; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) die "Tham số không hợp lệ: $1" ;;
  esac
done

command -v docker >/dev/null || die "Cần cài Docker trước (https://docs.docker.com/engine/install/ubuntu/)"
docker compose version >/dev/null 2>&1 || die "Cần Docker Compose v2 (docker compose)"

# 1) .env.prod
[ -f .env.prod ] || { cp .env.prod.example .env.prod; chmod 600 .env.prod; info "Đã tạo .env.prod"; }
setval() {  # setval KEY VALUE  -> ghi/ghi đè trong .env.prod
  if grep -q "^$1=" .env.prod; then sed -i "s|^$1=.*|$1=$2|" .env.prod; else echo "$1=$2" >> .env.prod; fi
}
[ -n "$ADDR_ARG" ] && setval WAZUH_MANAGER_PUBLIC_ADDRESS "$ADDR_ARG"
set -a; . ./.env.prod; set +a
[ -n "${WAZUH_MANAGER_PUBLIC_ADDRESS:-}" ] || die "Thiếu địa chỉ máy quản lý. Chạy lại với --address <IP-hoặc-tên-miền>[,...]"

# 2) Tài nguyên: khuyến nghị >= 4 vCPU, 8 GB RAM, 100 GB đĩa cho tới ~25 server
mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
cpus=$(nproc)
disk_gb=$(df -BG --output=avail /var/lib/docker 2>/dev/null | tail -1 | tr -dc 0-9 || echo 0)
info "Máy quản lý: ${cpus} vCPU, ${mem_mb} MB RAM, ${disk_gb:-?} GB trống cho Docker"
if [ "$LITE" = 1 ]; then
  [ "$mem_mb" -lt 1800 ] && warn "RAM < 2 GB: chế độ nhẹ cần tối thiểu ~2 GB (tốt nhất 3-4 GB) + ít swap."
elif [ "$mem_mb" -lt 7500 ]; then
  warn "RAM < 8 GB: cân nhắc --lite (một VPS nhỏ), hoặc indexer có thể bị thiếu bộ nhớ."
fi
[ "$cpus" -lt 4 ] && warn "Ít hơn 4 vCPU: nên dùng máy mạnh hơn khi có nhiều server."
[ "${disk_gb:-0}" -gt 0 ] && [ "${disk_gb:-0}" -lt 80 ] && warn "Đĩa trống < 80 GB: dữ liệu cảnh báo sẽ đầy nhanh, xem mục Lưu trữ trong README."
if [ "$LITE" = 1 ]; then
  setval INDEXER_HEAP_SIZE "512m"; info "Chế độ nhẹ: INDEXER_HEAP_SIZE=512m, không chạy dashboard (dùng soc-query.sh)."
elif [ -z "${INDEXER_HEAP_SIZE:-}" ]; then
  heap=$(( mem_mb / 2 / 1024 )); [ "$heap" -lt 2 ] && heap=2; [ "$heap" -gt 8 ] && heap=8
  setval INDEXER_HEAP_SIZE "${heap}g"; info "INDEXER_HEAP_SIZE=${heap}g (khoảng 1/2 RAM)"
fi

SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

# 3) vm.max_map_count cho OpenSearch
cur=$(cat /proc/sys/vm/max_map_count 2>/dev/null || echo 0)
if [ "$cur" -lt 262144 ]; then
  warn "vm.max_map_count=$cur < 262144, đang đặt lại (cần sudo)..."
  $SUDO sysctl -w vm.max_map_count=262144 >/dev/null
  echo 'vm.max_map_count=262144' | $SUDO tee /etc/sysctl.d/99-wazuh.conf >/dev/null
fi

# 4) Chứng chỉ TLS (CA riêng) + mật khẩu ngẫu nhiên cho mọi tài khoản
if [ -f config/root-ca/certs/root-ca.pem ] && [ "$RENEW" = 0 ]; then
  warn "Đã có config/ (chứng chỉ + mật khẩu): giữ nguyên. Đổi/thêm địa chỉ manager: chạy lại với --renew-manager-cert."
fi
mkdir -p config
docker run --rm -e AGENT_SANS="$WAZUH_MANAGER_PUBLIC_ADDRESS" -e OUT_DIR=/out -e RENEW_MANAGER_CERT="$RENEW" \
  -v "$PWD/config:/out" -v "$PWD/scripts/gen-certs.sh:/gen-certs.sh:ro" \
  --user 0 --entrypoint bash "wazuh/wazuh-indexer:${WAZUH_VERSION:-5.0.0}" /gen-certs.sh
[ -n "$SUDO" ] && $SUDO chown "$(id -u):$(id -g)" config/credentials config/credentials/*.env 2>/dev/null || true
chmod 700 config/credentials 2>/dev/null || true

# 5) Kiểm tra SAN của chứng chỉ manager có đủ địa chỉ đã khai báo
san=$(docker run --rm -v "$PWD/config:/c:ro" --entrypoint openssl "wazuh/wazuh-indexer:${WAZUH_VERSION:-5.0.0}" \
      x509 -in /c/wazuh_manager/certs/wazuh.manager-remoted.pem -noout -ext subjectAltName 2>/dev/null | tail -1)
IFS=',' read -ra addrs <<< "$WAZUH_MANAGER_PUBLIC_ADDRESS"
for a in "${addrs[@]}"; do
  a=$(echo "$a" | tr -d ' '); [ -z "$a" ] && continue
  echo "$san" | grep -q -- "$a" || warn "Chứng chỉ manager CHƯA có '$a' trong SAN: agent gọi bằng địa chỉ này sẽ bị từ chối TLS."
done

if [ "$RENEW" = 1 ] && docker ps --format '{{.Names}}' | grep -qx wazuh.manager; then
  info "Khởi động lại manager để dùng chứng chỉ mới..."
  docker compose -f docker-compose.prod.yml --env-file .env.prod restart wazuh.manager >/dev/null
fi

if [ "$LITE" = 1 ]; then
  LITE_MSG=" (chế độ nhẹ: heap 512m, không dashboard)"
  START_CMD="./scripts/prod/lite-up.sh            # chỉ indexer + manager + nạp nội dung (thêm --enrich để bật Telegram/email)"
  VIEW_MSG="./scripts/prod/soc-query.sh           # xem cảnh báo gần đây từ dòng lệnh (thay cho dashboard); cảnh báo critical đẩy qua Telegram/email nếu bật --enrich"
fi
cat <<MSG

Xong.${LITE_MSG:-} Các bước tiếp theo (chi tiết: docs/production.vi.md):
  1. Khởi động:   ${START_CMD:-docker compose -f docker-compose.prod.yml --env-file .env.prod up -d}
  2. Tường lửa:   sudo ./scripts/prod/manager-firewall.sh            (xem trước)
                  sudo ./scripts/prod/manager-firewall.sh --apply    (áp dụng)
  3. Cài agent:   ./scripts/prod/deploy-agents.sh hosts.txt          (nhiều server qua SSH)
                  hoặc cài tay từng server: docs/production.vi.md, mục "Cài agent"
  4. Xem cảnh báo: ${VIEW_MSG:-ssh -L 8443:127.0.0.1:${DASHBOARD_PORT:-8443} user@<máy-quản-lý>  rồi mở https://localhost:8443 (user admin)}
MSG
