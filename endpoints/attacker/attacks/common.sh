#!/bin/bash
# Dùng chung cho các kịch bản tấn công giả lập. CHỈ chạy trong lab mini-SOC.
TARGET="${TARGET:-debian13}"
LAB_NET_PREFIX="${LAB_NET_PREFIX:-172.30.30}"
banner() { printf '\n\033[1;31m[ATTACK]\033[0m %s\n' "$*"; }

# Rào chắn: chỉ cho phép mục tiêu nằm trong dải mạng lab (lab-net, mặc định 172.30.30.0/24).
# Không có cờ bỏ qua: các kịch bản này dùng để kiểm thử lab, không để nhắm vào máy khác.
_tip=$(getent ahostsv4 "$TARGET" 2>/dev/null | awk 'NR==1{print $1}')
case "$_tip" in
  "$LAB_NET_PREFIX".*) ;;
  *) echo "[ATTACK] Từ chối: mục tiêu '$TARGET' (${_tip:-không phân giải được}) không thuộc mạng lab ${LAB_NET_PREFIX}.0/24." >&2
     echo "[ATTACK] Kịch bản chỉ được chạy với máy nạn nhân trong lab mini-SOC." >&2
     exit 1 ;;
esac

# Mật khẩu tài khoản victim của lab (scripts/setup.sh sinh ngẫu nhiên, truyền qua docker-compose).
need_victim_password() {
  PASS="${VICTIM_PASSWORD:-}"
  if [ -z "$PASS" ]; then
    echo "[ATTACK] Thiếu VICTIM_PASSWORD: chạy ./scripts/setup.sh rồi 'docker compose up -d' lại." >&2
    exit 1
  fi
}
