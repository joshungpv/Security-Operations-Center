#!/usr/bin/env bash
# mini-SOC chế độ NHẸ – khởi động lõi SIEM cho MỘT VPS nhỏ (2-4 GB RAM): indexer + manager + nạp nội dung,
# KHÔNG chạy dashboard (dashboard tốn ~0,3-1 GB RAM). Xem cảnh báo bằng scripts/prod/soc-query.sh, và/hoặc
# đẩy cảnh báo critical qua Telegram/email (--enrich). Chạy ./scripts/prod/setup-manager.sh --lite trước.
#
#   ./scripts/prod/lite-up.sh            # indexer + manager + content-init
#   ./scripts/prod/lite-up.sh --enrich   # thêm soc-enricher (Telegram/email/VirusTotal/OTX/LLM/Jira)
#   ./scripts/prod/lite-up.sh --down     # dừng
set -euo pipefail
cd "$(dirname "$0")/../.."

C="docker compose -f docker-compose.prod.yml --env-file .env.prod"
[ -f .env.prod ] || { echo "Chưa có .env.prod: chạy ./scripts/prod/setup-manager.sh --lite --address <...> trước." >&2; exit 1; }

case "${1:-}" in
  --down) exec $C down ;;
  --enrich) PROFILE="--profile enrich"; EXTRA="soc-enricher" ;;
  "") PROFILE=""; EXTRA="" ;;
  *) echo "Tham số không hợp lệ: $1 (dùng --enrich hoặc --down)" >&2; exit 1 ;;
esac

heap=$(grep -s '^INDEXER_HEAP_SIZE=' .env.prod | cut -d= -f2-)
echo "[lite-up] khởi động lõi SIEM (indexer heap ${heap:-?}, không dashboard)..."
# Chỉ nêu đích danh các service cần: dashboard KHÔNG nằm trong danh sách nên không chạy.
# shellcheck disable=SC2086
$C $PROFILE up -d wazuh.indexer wazuh.manager content-init $EXTRA

echo "[lite-up] chờ indexer + manager 'healthy' (docker compose ... ps), rồi xem log content-init:"
echo "  $C ps"
echo "  docker logs -f wazuh.content-init    # chờ dòng [content-init] xong"
echo "[lite-up] Xem cảnh báo: ./scripts/prod/soc-query.sh"
