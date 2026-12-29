#!/bin/bash
# Theo dõi file mới ghi vào các thư mục nhạy cảm, quét bằng YARA và ghi kết quả
# dạng JSON (mỗi dòng một sự kiện) vào /var/log/yara/yara.json cho Wazuh agent đọc.
# YARA_QUARANTINE=true  -> chuyển file khớp rule vào /var/quarantine (response tự động)
WATCH_DIRS="${YARA_WATCH_DIRS:-/var/www/html/uploads /tmp /home}"
RULES="${YARA_RULES:-/etc/yara/rules.yar}"
OUT=/var/log/yara/yara.json
QUAR=/var/quarantine

json_escape() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }

inotifywait -m -r -q -e close_write -e moved_to --format '%w%f' $WATCH_DIRS | while read -r f; do
  [ -f "$f" ] || continue
  matches=$(yara -w "$RULES" "$f" 2>/dev/null | awk '{print $1}' | paste -sd, -)
  [ -z "$matches" ] && continue
  sha256=$(sha256sum "$f" | cut -d' ' -f1); md5=$(md5sum "$f" | cut -d' ' -f1)
  size=$(stat -c %s "$f"); action="detected"
  if [ "${YARA_QUARANTINE:-true}" = "true" ]; then
    mv "$f" "$QUAR/${sha256}.quarantine" && chmod 000 "$QUAR/${sha256}.quarantine" && action="quarantined"
  fi
  printf '{"timestamp":"%s","program":"yara","host":"%s","yara":{"rules":"%s","file":%s,"sha256":"%s","md5":"%s","size":%s,"action":"%s"}}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(hostname)" "$matches" "$(json_escape "$f")" "$sha256" "$md5" "$size" "$action" >> "$OUT"
  logger -t yara "YARA match rules=$matches file=$f sha256=$sha256 action=$action"
done
