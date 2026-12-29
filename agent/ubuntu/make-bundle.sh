#!/usr/bin/env bash
# Tạo bundle agent cho server KHÔNG tới được packages.wazuh.com (mạng kín, proxy chặn...).
# Chạy trên máy có Docker (VD máy quản lý). Bundle = /var/ossec của image chính thức
# wazuh/wazuh-agent (bản dựng Amazon Linux 2023, đã chạy được trên Ubuntu 24.04/26.04).
# Cách cài khuyến nghị vẫn là --method apt (gói .deb chính thức của Wazuh).
#   ./agent/ubuntu/make-bundle.sh [5.0.0]   -> dist/wazuh-agent-5.0.0-bundle.tar.gz
set -euo pipefail
cd "$(dirname "$0")/../.."
VER="${1:-${WAZUH_VERSION:-5.0.0}}"
mkdir -p dist
OUT="dist/wazuh-agent-$VER-bundle.tar.gz"
# docker export giữ nguyên chủ sở hữu/quyền của file; đóng gói lại trong một container
# Ubuntu (GNU tar) vì image agent không có tar.
uid=$(docker run --rm --entrypoint sh "wazuh/wazuh-agent:$VER" -c 'id -u wazuh 2>/dev/null || echo 101')
cid=$(docker create "wazuh/wazuh-agent:$VER"); trap 'docker rm -f "$cid" >/dev/null' EXIT
docker export "$cid" | docker run -i --rm --network none -e UID_W="$uid" -e VER="$VER" "${BUNDLE_TAR_IMAGE:-ubuntu:24.04}" bash -c '
  set -e; mkdir -p /b; tar -C /b -xf - var/ossec
  # Làm giống phần khởi tạo của image: đưa các file "exclusion" (internal_options.conf...) về chỗ
  cp -a /b/var/ossec/data_tmp/exclusion/var/ossec/. /b/var/ossec/ 2>/dev/null || true
  rm -rf /b/var/ossec/data_tmp
  : > /b/var/ossec/etc/client.keys
  echo "$UID_W" > /b/bundle-wazuh-uid; echo "$VER" > /b/bundle-version
  tar -C /b --numeric-owner -czf - .' > "$OUT"
tar -tzf "$OUT" ./var/ossec/bin/wazuh-agentd >/dev/null
sha256sum "$OUT"
echo "Cài: sudo ./agent/ubuntu/install-agent.sh --method bundle --package dist/wazuh-agent-$VER-bundle.tar.gz --token-file ..."
