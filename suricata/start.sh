#!/bin/bash
# Khởi động Suricata ở chế độ IDS (af-packet) trên card mạng của máy Debian 13.
# SURICATA_UPDATE=yes -> tải thêm bộ rule ET Open bằng suricata-update (cần Internet).
set -e
IFACE="${SURICATA_IFACE:-eth0}"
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

# Đợi card mạng của container mục tiêu sẵn sàng
for _ in $(seq 1 30); do ip link show "$IFACE" >/dev/null 2>&1 && break; sleep 1; done
exec /docker-entrypoint.sh -i "$IFACE" -S /opt/mini-soc/rules/local.rules $EXTRA "$@"
