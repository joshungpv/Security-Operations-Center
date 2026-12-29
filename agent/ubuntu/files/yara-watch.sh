#!/bin/bash
# mini-SOC YARA watcher cho server thật: quét file mới ghi vào các thư mục hay bị
# thả mã độc, ghi kết quả JSON (mỗi dòng một sự kiện) vào /var/log/yara/yara.json.
# Cấu hình trong /etc/default/mini-soc-yara:
#   YARA_WATCH_DIRS   các thư mục theo dõi (đệ quy), cách nhau bởi dấu cách
#   YARA_QUARANTINE   true = chuyển file khớp rule vào /var/quarantine (mặc định false)
#   YARA_MAX_SIZE     bỏ qua file lớn hơn (byte), mặc định 50 MB
set -u
[ -f /etc/default/mini-soc-yara ] && . /etc/default/mini-soc-yara
WATCH_DIRS="${YARA_WATCH_DIRS:-/tmp /var/tmp /dev/shm}"
RULES="${YARA_RULES:-/etc/yara/rules.yar}"
MAX_SIZE="${YARA_MAX_SIZE:-52428800}"
OUT=/var/log/yara/yara.json
QUAR=/var/quarantine
mkdir -p /var/log/yara "$QUAR"; chmod 700 "$QUAR"; touch "$OUT"

dirs=(); for d in $WATCH_DIRS; do [ -d "$d" ] && dirs+=("$d"); done
[ ${#dirs[@]} -eq 0 ] && { echo "Không có thư mục nào để theo dõi"; exit 1; }

json_str() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }

inotifywait -m -r -q -e close_write -e moved_to --format '%w%f' "${dirs[@]}" | while IFS= read -r f; do
  [ -f "$f" ] || continue
  size=$(stat -c %s "$f" 2>/dev/null || echo 0)
  [ "$size" -gt "$MAX_SIZE" ] && continue
  matches=$(yara -w "$RULES" "$f" 2>/dev/null | awk '{print $1}' | paste -sd, -)
  [ -z "$matches" ] && continue
  sha256=$(sha256sum "$f" | cut -d' ' -f1); md5=$(md5sum "$f" | cut -d' ' -f1)
  action="detected"
  if [ "${YARA_QUARANTINE:-false}" = "true" ]; then
    mv "$f" "$QUAR/${sha256}.quarantine" && chmod 000 "$QUAR/${sha256}.quarantine" && action="quarantined"
  fi
  printf '{"timestamp":"%s","program":"yara","host":"%s","yara":{"rules":"%s","file":%s,"sha256":"%s","md5":"%s","size":%s,"action":"%s"}}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$matches" "$(json_str "$f")" "$sha256" "$md5" "$size" "$action" >> "$OUT"
  logger -t mini-soc-yara "YARA match rules=$matches file=$f sha256=$sha256 action=$action"
done
