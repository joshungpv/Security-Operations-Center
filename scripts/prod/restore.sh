#!/usr/bin/env bash
# Khôi phục máy quản lý từ bản sao lưu của backup.sh (chạy bằng root, trong thư mục repo).
#   sudo ./scripts/prod/restore.sh /var/backups/mini-soc/mini-soc-YYYYmmdd-HHMMSS.tar.gz
# Dừng stack, ghi đè config/ + .env.prod + volume của manager, rồi khởi động lại.
# Agent đã đăng ký vẫn kết nối được nếu máy mới giữ cùng địa chỉ (IP/tên miền) cũ.
set -euo pipefail
cd "$(dirname "$0")/../.."
SRC="${1:?Cần đường dẫn file sao lưu}"; PROJECT=mini-soc-prod
read -r -p "Ghi đè cấu hình và dữ liệu manager hiện tại bằng $SRC? Gõ YES để tiếp tục: " ok
[ "$ok" = YES ] || { echo "Huỷ."; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
tar -xzf "$SRC" -C "$tmp"
docker compose -f docker-compose.prod.yml --env-file .env.prod down 2>/dev/null || true
rm -rf config; tar -xzf "$tmp/repo-config.tar.gz"
for f in "$tmp"/vol-*.tar.gz; do
  v=$(basename "$f" .tar.gz); v="${PROJECT}_${v#vol-}"
  docker volume create "$v" >/dev/null
  docker run --rm --network none -v "$v:/v" -v "$tmp:/in:ro" "${BACKUP_IMAGE:-ubuntu:24.04}" \
    sh -c "find /v -mindepth 1 -maxdepth 1 ! -name vd -exec rm -rf {} +; tar --numeric-owner -xzf /in/$(basename "$f") -C /v"
  echo "[restore] $v"
done
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d
echo "[restore] Xong. Kiểm tra: ./scripts/prod/check-agents.sh"
