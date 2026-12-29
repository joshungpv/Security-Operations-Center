#!/usr/bin/env bash
# Sao lưu máy quản lý: chứng chỉ, mật khẩu, .env.prod và trạng thái của Wazuh manager
# (danh sách agent đã đăng ký, enrollment token, cấu hình, API). Chạy bằng root trên máy quản lý.
# Bỏ qua CSDL lỗ hổng (queue/vd, vài GB) vì manager tự tải lại.
#   sudo ./scripts/prod/backup.sh            -> $BACKUP_DIR/mini-soc-YYYYmmdd-HHMMSS.tar.gz
# Lịch hằng ngày (crontab -e của root):
#   30 2 * * * cd /đường/dẫn/repo && ./scripts/prod/backup.sh >> /var/log/mini-soc-backup.log 2>&1
# Bản sao lưu chứa MẬT KHẨU và KHOÁ RIÊNG: cất ở nơi an toàn, chép thêm một bản ra ngoài máy.
# Dữ liệu cảnh báo trong indexer KHÔNG nằm trong bản sao lưu này (xem README, mục Sao lưu).
set -euo pipefail
cd "$(dirname "$0")/../.."
ENV_DIR="${BACKUP_DIR:-}"; ENV_KEEP="${BACKUP_KEEP:-}"
[ -f .env.prod ] && { set -a; . ./.env.prod; set +a; }
DIR="${ENV_DIR:-${BACKUP_DIR:-/var/backups/mini-soc}}"; KEEP="${ENV_KEEP:-${BACKUP_KEEP:-14}}"
PROJECT=mini-soc-prod
ts=$(date +%Y%m%d-%H%M%S); out="$DIR/mini-soc-$ts.tar.gz"
umask 077; mkdir -p "$DIR"; tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

tar -czf "$tmp/repo-config.tar.gz" config .env.prod 2>/dev/null || tar -czf "$tmp/repo-config.tar.gz" config
for v in wazuh_etc wazuh_api_configuration wazuh_var_multigroups wazuh_queue; do
  vol="${PROJECT}_$v"
  docker volume inspect "$vol" >/dev/null 2>&1 || { echo "[backup] bỏ qua volume không tồn tại: $vol"; continue; }
  docker run --rm --network none -v "$vol:/v:ro" -v "$tmp:/out" "${BACKUP_IMAGE:-ubuntu:24.04}" \
    tar --numeric-owner --exclude=./vd -czf "/out/vol-$v.tar.gz" -C /v .
done
docker image inspect wazuh/wazuh-manager:"${WAZUH_VERSION:-5.0.0}" --format '{{.Id}}' > "$tmp/versions.txt" 2>/dev/null || true
tar -czf "$out" -C "$tmp" .
echo "[backup] $out ($(du -h "$out" | cut -f1))"
ls -1t "$DIR"/mini-soc-*.tar.gz 2>/dev/null | tail -n +$((KEEP+1)) | xargs -r rm -f
