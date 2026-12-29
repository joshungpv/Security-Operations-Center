#!/usr/bin/env bash
# Tường lửa cho MÁY QUẢN LÝ ở chế độ production (chạy bằng root).
#   sudo ./scripts/prod/manager-firewall.sh            xem trước các lệnh (không thay đổi gì)
#   sudo ./scripts/prod/manager-firewall.sh --apply    áp dụng
#   sudo ./scripts/prod/manager-firewall.sh --remove   gỡ phần lọc cổng agent
#   thêm --skip-ufw nếu tường lửa của máy đã do nơi khác quản lý (VD security group của cloud)
#
# Hai lớp, vì cổng do Docker publish ĐI VÒNG QUA UFW:
#   1) UFW cho chính máy quản lý: chặn mọi kết nối vào, chỉ cho SSH (từ ADMIN_ALLOWED_SOURCES).
#   2) Chuỗi iptables DOCKER-USER: cổng agent (AGENT_PORT, mặc định 1517) chỉ nhận kết nối
#      từ AGENT_ALLOWED_SOURCES. Được giữ qua reboot bằng service mini-soc-docker-user.
# Dashboard (8443) và API (55000) mặc định chỉ nghe 127.0.0.1 nên không cần mở.
# Biến lấy từ .env.prod.
set -euo pipefail
cd "$(dirname "$0")/../.."
ACTION=plan; SKIP_UFW=false
for a in "$@"; do
  case "$a" in
    --apply) ACTION=apply ;; --remove) ACTION=remove ;; --plan) ;;
    --skip-ufw) SKIP_UFW=true ;;   # tường lửa máy đã do nơi khác lo (VD security group của nhà cung cấp)
    *) echo "Dùng: $0 [--apply|--remove] [--skip-ufw]"; exit 1 ;;
  esac
done
[ "$(id -u)" -eq 0 ] || { echo "Cần chạy bằng root (sudo)" >&2; exit 1; }
[ -f .env.prod ] && { set -a; . ./.env.prod; set +a; }
PORT="${AGENT_PORT:-1517}"
SUBNET="${SOC_NET_SUBNET:-172.31.250.0/24}"
split() { echo "$1" | tr ',' ' ' | xargs -n1 2>/dev/null | sed '/^$/d'; }
AGENT_SRC=$(split "${AGENT_ALLOWED_SOURCES:-}")
ADMIN_SRC=$(split "${ADMIN_ALLOWED_SOURCES:-}")
ME=$(who -m 2>/dev/null | sed -n 's/.*(\([0-9a-fA-F.:]*\)).*/\1/p'); [ -z "$ME" ] && { ME="${SSH_CLIENT:-}"; ME="${ME%% *}"; }

run() { if [ "$ACTION" = apply ] || [ "$ACTION" = remove ]; then echo "+ $*"; "$@"; else echo "  $*"; fi; }

HOOK=/usr/local/sbin/mini-soc-docker-user
UNIT=/etc/systemd/system/mini-soc-docker-user.service

if [ "$ACTION" = remove ]; then
  [ -d /run/systemd/system ] && { systemctl disable --now mini-soc-docker-user 2>/dev/null || true; }
  for ipt in iptables ip6tables; do
    command -v $ipt >/dev/null || continue
    while $ipt -D DOCKER-USER -p tcp -m conntrack --ctorigdstport "$PORT" --ctdir ORIGINAL -j MINI-SOC-AGENT 2>/dev/null; do :; done
    $ipt -F MINI-SOC-AGENT 2>/dev/null; $ipt -X MINI-SOC-AGENT 2>/dev/null || true
  done
  rm -f "$HOOK" "$UNIT"; [ -d /run/systemd/system ] && systemctl daemon-reload
  echo "Đã gỡ lọc cổng agent $PORT (UFW giữ nguyên)."; exit 0
fi

# ── 1) UFW ──
if $SKIP_UFW; then echo "== Bỏ qua UFW (--skip-ufw)"; else
ssh_ports=$(sshd -T 2>/dev/null | awk '/^port /{print $2}' | sort -u)
[ -n "$ssh_ports" ] || { echo "Không xác định được cổng SSH (sshd -T). Dừng để tránh tự khoá mình." >&2; exit 1; }
echo "== UFW trên máy quản lý (cổng SSH: $ssh_ports)"
command -v ufw >/dev/null || run apt-get install -y ufw
for p in $ssh_ports; do
  if [ -z "$ADMIN_SRC" ]; then
    run ufw allow "$p/tcp"
  else
    for s in $ADMIN_SRC ${ME:-}; do run ufw allow from "$s" to any port "$p" proto tcp; done
  fi
done
run ufw default deny incoming
run ufw default allow outgoing
run ufw --force enable
fi

# ── 2) DOCKER-USER cho cổng agent ──
echo "== Lọc cổng agent $PORT/tcp (Docker) – nguồn cho phép: ${AGENT_SRC:-<mọi IP>}"
if [ -z "$AGENT_SRC" ]; then
  echo "  (AGENT_ALLOWED_SOURCES trống: cổng $PORT mở cho mọi IP. Agent vẫn phải có token + TLS,"
  echo "   nhưng nên liệt kê IP các server trong .env.prod rồi chạy lại.)"
fi
hook_body() {
  cat <<EOF
#!/bin/sh
# Sinh bởi scripts/prod/manager-firewall.sh – lọc nguồn cho cổng agent $PORT/tcp của mini-SOC.
for ipt in iptables ip6tables; do
  command -v \$ipt >/dev/null || continue
  \$ipt -N MINI-SOC-AGENT 2>/dev/null || \$ipt -F MINI-SOC-AGENT
  \$ipt -N DOCKER-USER 2>/dev/null || true
EOF
  echo "  [ \$ipt = iptables ] && \$ipt -A MINI-SOC-AGENT -s $SUBNET -j RETURN"
  if [ -z "$AGENT_SRC" ]; then
    echo '  $ipt -A MINI-SOC-AGENT -j RETURN'
  else
    for s in $AGENT_SRC; do
      if [[ "$s" == *:* ]]; then echo "  [ \$ipt = ip6tables ] && \$ipt -A MINI-SOC-AGENT -s $s -j RETURN"
      else echo "  [ \$ipt = iptables ] && \$ipt -A MINI-SOC-AGENT -s $s -j RETURN"; fi
    done
    echo '  $ipt -A MINI-SOC-AGENT -j DROP'
  fi
  cat <<EOF
  \$ipt -C DOCKER-USER -p tcp -m conntrack --ctorigdstport $PORT --ctdir ORIGINAL -j MINI-SOC-AGENT 2>/dev/null \\
    || \$ipt -I DOCKER-USER -p tcp -m conntrack --ctorigdstport $PORT --ctdir ORIGINAL -j MINI-SOC-AGENT
done
exit 0
EOF
}
if [ "$ACTION" = apply ]; then
  hook_body > "$HOOK"; chmod 755 "$HOOK"
  cat > "$UNIT" <<EOF
[Unit]
Description=mini-SOC: lọc nguồn cho cổng agent $PORT (DOCKER-USER)
After=docker.service
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$HOOK

[Install]
WantedBy=docker.service multi-user.target
EOF
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload; systemctl enable mini-soc-docker-user >/dev/null 2>&1
    systemctl restart mini-soc-docker-user
    echo "+ $HOOK (đã cài service mini-soc-docker-user, tự chạy lại khi Docker/máy khởi động)"
  else
    "$HOOK"; echo "+ $HOOK (máy không dùng systemd: cần chạy lại lệnh này sau mỗi lần khởi động lại Docker)"
  fi
  iptables -S MINI-SOC-AGENT
else
  hook_body | sed 's/^/  | /'
  echo
  echo "Chưa thay đổi gì. Kiểm tra lại rồi chạy:  sudo $0 --apply"
  [ -n "${ME:-}" ] && echo "IP phiên SSH hiện tại của bạn: $ME (được thêm vào luật SSH khi có ADMIN_ALLOWED_SOURCES)"
fi
