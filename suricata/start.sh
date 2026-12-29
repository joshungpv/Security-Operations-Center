#!/bin/bash
# Khởi động Suricata ở chế độ IDS (af-packet) trên card mạng của máy Debian 13.
# SURICATA_UPDATE=yes -> tải thêm bộ rule ET Open bằng suricata-update (cần Internet).
set -e
# Mặc định nghe trên MỌI card mạng của endpoint (trừ lo). debian13 ở nhiều mạng
# (agent-net, lab-net) nên nếu cố định eth0 sẽ bỏ sót lưu lượng tấn công ở card khác.
# Đặt SURICATA_IFACE để ép một card cụ thể.
IFACE="${SURICATA_IFACE:-}"
EXTRA=""
if [ "${SURICATA_UPDATE:-no}" = "yes" ]; then
  echo "[suricata] Đang tải ET Open bằng suricata-update ..."
  suricata-update --no-test || echo "[suricata] suricata-update lỗi, chỉ dùng local.rules"
fi
if [ -s /var/lib/suricata/rules/suricata.rules ]; then
  EXTRA="-S /var/lib/suricata/rules/suricata.rules"
fi
# Tạo suricata.yaml từ bản gốc của image, chỉ giữ các loại sự kiện EVE hữu ích cho SOC
# (alert, http, ssh, fileinfo, anomaly, drop) để không làm ngập Wazuh bởi flow/stats.
[ -e /etc/suricata/suricata.yaml ] || cp /etc/suricata.dist/suricata.yaml /etc/suricata/suricata.yaml
python3 - <<'PY'
import yaml
p = "/etc/suricata/suricata.yaml"
with open(p) as f:
    cfg = yaml.safe_load(f)
keep = {"alert", "http", "ssh", "fileinfo", "anomaly", "drop"}
for out in cfg.get("outputs", []):
    eve = out.get("eve-log")
    if isinstance(eve, dict):
        eve["filename"] = "/var/log/suricata/eve.json"
        types = []
        for t in eve.get("types", []):
            name = t if isinstance(t, str) else next(iter(t))
            if name in keep:
                types.append(t)
        eve["types"] = types
        break
cfg.setdefault("stats", {})["enabled"] = False
with open(p, "w") as f:
    f.write("%YAML 1.1\n---\n")
    yaml.safe_dump(cfg, f, default_flow_style=False, sort_keys=False)
PY

# Đợi card mạng của container mục tiêu sẵn sàng rồi dựng danh sách -i
if [ -n "$IFACE" ]; then
  for _ in $(seq 1 30); do ip link show "$IFACE" >/dev/null 2>&1 && break; sleep 1; done
  IFACE_ARGS="-i $IFACE"
else
  for _ in $(seq 1 30); do [ -n "$(ls /sys/class/net | grep -vx lo)" ] && ip -o link show up 2>/dev/null | grep -q 'eth' && break; sleep 1; done
  IFACE_ARGS=""
  for n in $(ls /sys/class/net | grep -vx lo); do IFACE_ARGS="$IFACE_ARGS -i $n"; done
  [ -z "$IFACE_ARGS" ] && IFACE_ARGS="-i eth0"
  echo "[suricata] nghe trên:$IFACE_ARGS"
fi
exec /docker-entrypoint.sh $IFACE_ARGS -S /opt/mini-soc/rules/local.rules $EXTRA "$@"
